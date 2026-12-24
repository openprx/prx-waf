#!/usr/bin/env python3
"""Q03: Failover & disaster-recovery verdict engine (strict anti-fake-green).

Evaluates DR and failover drill probe logs with:
- Business marker body verification (rejects persistent 404/503/missing marker)
- Strict HTTP status validation (rejects malformed status strings like "000" or "")
- Independent /readyz readiness verification
- Original write-entry writeback & multi-node readback verification
- Monotonic sequence watermark RPO calculation (`lost_writes`)
- Real RTO measurement from fault injection to first healthy business response

Standard library only.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def parse_http_status(raw: object) -> int | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if 100 <= raw <= 599 else None
    if isinstance(raw, str):
        s = raw.strip()
        if len(s) == 3 and s.isdigit():
            val = int(s)
            return val if 100 <= val <= 599 else None
    return None


def evaluate_drill(evidence: dict) -> dict:
    """Judge one failover/DR drill record. Never passes on missing or invalid data."""
    reasons: list[str] = []
    probes = evidence.get("probes")
    if not isinstance(probes, list) or len(probes) == 0:
        return {
            "verdict": "FAILED",
            "rto_secs": None,
            "rpo_lost_writes": None,
            "reasons": ["empty probe sample set"],
        }

    expected_marker = str(evidence.get("expected_marker") or "").strip()
    expected_status = parse_http_status(evidence.get("expected_status", 200))
    if not expected_marker:
        reasons.append("missing expected_marker in drill specification")
    if expected_status is None:
        reasons.append("invalid expected_status in drill specification")

    fault_at = evidence.get("fault_injected_at_s")
    if fault_at is None or isinstance(fault_at, bool) or not isinstance(fault_at, (int, float)):
        reasons.append("missing or invalid fault_injected_at_s (RTO cannot be verified)")
        fault_at = None
    first_healthy_after_fault: float | None = None
    valid_business_hits = 0
    malformed_statuses = 0
    ready_ok_count = 0
    per_node: dict[str, dict] = {}
    require_ready = bool(evidence.get("require_ready_probe", True))

    for sample in probes:
        node = str(sample.get("node") or "_default")
        nstate = per_node.setdefault(
            node,
            {
                "proxy_samples": 0,
                "ready_samples": 0,
                "ready_ok": 0,
                "valid_hits": 0,
                "first_post_fault_ok": None,
                "post_recovery_failures": 0,
            },
        )
        status = parse_http_status(sample.get("status"))
        if status is None:
            malformed_statuses += 1
            continue
        nstate["proxy_samples"] += 1
        body = str(sample.get("body") or "")
        raw_ready = sample.get("ready_status")
        ready_status = parse_http_status(raw_ready)
        if raw_ready is not None:
            if ready_status is None:
                malformed_statuses += 1
                continue
            nstate["ready_samples"] += 1
            if ready_status == 200:
                ready_ok_count += 1
                nstate["ready_ok"] += 1
        marker_ok = bool(expected_marker) and (expected_marker in body)
        sample_ok = (
            status == expected_status
            and marker_ok
            and (ready_status == 200 if (require_ready and raw_ready is not None) else (ready_status is None or ready_status == 200))
        )
        t = sample.get("t_s")
        is_post_fault = fault_at is not None and isinstance(t, (int, float)) and float(t) >= float(fault_at)
        if sample_ok:
            valid_business_hits += 1
            nstate["valid_hits"] += 1
            if is_post_fault:
                if nstate["first_post_fault_ok"] is None:
                    nstate["first_post_fault_ok"] = float(t)
                if first_healthy_after_fault is None:
                    first_healthy_after_fault = float(t)
        elif is_post_fault and nstate["first_post_fault_ok"] is not None:
            nstate["post_recovery_failures"] += 1

    if malformed_statuses > 0:
        reasons.append(f"detected {malformed_statuses} malformed/invalid HTTP status value(s)")
    if valid_business_hits == 0:
        reasons.append("zero probes matched expected HTTP status and business marker body")
    if require_ready and ready_ok_count == 0:
        reasons.append("independent /readyz probe never returned 200")

    min_probed_nodes = evidence.get("min_probed_nodes")
    if min_probed_nodes is not None:
        real_nodes = [n for n in per_node if n != "_default"]
        if len(real_nodes) < int(min_probed_nodes):
            reasons.append(f"expected probes from at least {min_probed_nodes} distinct nodes, got {len(real_nodes)}")

    for node, nstate in sorted(per_node.items()):
        if node == "_default" and len(per_node) == 1:
            if evidence.get("require_continuous_recovery", False) and nstate["post_recovery_failures"] > 0:
                reasons.append(f"post-recovery outage detected ({nstate['post_recovery_failures']} failed probe(s))")
            continue
        if nstate["valid_hits"] == 0:
            reasons.append(f"node '{node}' never passed business probe")
        if require_ready and nstate["ready_ok"] == 0:
            reasons.append(f"node '{node}' never returned /readyz 200")
        if nstate["post_recovery_failures"] > 0:
            reasons.append(
                f"node '{node}' had {nstate['post_recovery_failures']} failed probe(s) after initial recovery"
            )

    # Original write-entry writeback & multi-node readback.
    writeback = evidence.get("writeback")
    min_readback_nodes = int(evidence.get("min_readback_nodes", 2))
    if not isinstance(writeback, dict) or not writeback.get("succeeded"):
        reasons.append("original-entry writeback missing or failed")
    else:
        readback_nodes = writeback.get("readback_nodes")
        if not isinstance(readback_nodes, list) or len(readback_nodes) < min_readback_nodes:
            reasons.append(
                f"multi-node readback requires at least {min_readback_nodes} nodes, got "
                f"{len(readback_nodes) if isinstance(readback_nodes, list) else 0}"
            )
        else:
            distinct_nodes = {str(n.get("node_id") or "").strip() for n in readback_nodes if isinstance(n, dict)}
            distinct_nodes.discard("")
            distinct_apis = {
                str(n.get("api") or "").strip()
                for n in readback_nodes
                if isinstance(n, dict) and n.get("api") is not None
            }
            distinct_apis.discard("")
            if len(distinct_nodes) < min_readback_nodes:
                reasons.append(
                    f"multi-node readback requires at least {min_readback_nodes} distinct node_ids"
                )
            elif any(isinstance(n, dict) and "api" in n for n in readback_nodes) and len(distinct_apis) < min_readback_nodes:
                reasons.append(
                    f"multi-node readback requires at least {min_readback_nodes} distinct node endpoints"
                )
            elif any(not n.get("matched") for n in readback_nodes):
                reasons.append("one or more surviving nodes failed readback of post-failover write")

    # Monotonic watermark & real RPO calculation.
    watermark = evidence.get("watermark")
    rpo_lost_writes: int | None = None
    if not isinstance(watermark, dict):
        reasons.append("monotonic write watermark missing (RPO unknown)")
    else:
        written = watermark.get("max_written_seq")
        recovered = watermark.get("max_recovered_seq")
        if not isinstance(written, int) or not isinstance(recovered, int) or written < 0 or recovered < 0:
            reasons.append("watermark missing integer max_written_seq/max_recovered_seq")
        elif recovered > written:
            reasons.append(f"corrupt watermark: recovered ({recovered}) > written ({written})")
        else:
            rpo_lost_writes = written - recovered
            max_allowed_loss = int(evidence.get("max_allowed_lost_writes", 0))
            if rpo_lost_writes > max_allowed_loss:
                reasons.append(f"RPO lost_writes={rpo_lost_writes} exceeds allowed {max_allowed_loss}")

    rto_secs: float | None = None
    if fault_at is not None and first_healthy_after_fault is not None:
        rto_secs = round(first_healthy_after_fault - float(fault_at), 3)
        max_rto = evidence.get("max_rto_secs")
        if max_rto is not None and rto_secs > float(max_rto):
            reasons.append(f"RTO {rto_secs}s exceeded threshold {max_rto}s")
    elif fault_at is not None:
        reasons.append("no healthy post-fault probe observed; RTO undefined")

    return {
        "verdict": "PASS" if not reasons else "FAILED",
        "rto_secs": rto_secs,
        "rpo_lost_writes": rpo_lost_writes,
        "valid_business_hits": valid_business_hits,
        "malformed_statuses": malformed_statuses,
        "reasons": reasons,
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Evaluate failover/DR drill evidence")
    ap.add_argument("evidence_json", help="Path to drill evidence JSON")
    ap.add_argument("--out", default="", help="Optional output verdict JSON path")
    args = ap.parse_args(argv)
    evidence = json.loads(Path(args.evidence_json).read_text(encoding="utf-8"))
    verdict = evaluate_drill(evidence)
    out_text = json.dumps(verdict, indent=2)
    if args.out:
        Path(args.out).write_text(out_text + "\n", encoding="utf-8")
    else:
        print(out_text)
    return 0 if verdict["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
