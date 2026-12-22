#!/usr/bin/env python3
"""The Lane 2 corpus gate against tests/lane2/baseline.json (A07).

The gate compared totals: attacks detected, benign false positives, blocking
false positives. A run that lost three `rce` detections and gained three `xss`
ones, or traded a `fp-log` for a `fp-block`, could pass unchanged. It now gates
without offsets:

  * attacks: every family's detected count may not fall below its baseline
    (`by_family`), and neither may the total;
  * benign: every false-positive bucket (`fp-log`, `fp-block`) may not exceed
    its baseline, and neither may the totals;
  * the corpus may not shrink.

The corpus is deterministic, so there is no tolerance.

It also prints the per-case diff against the baseline: benign cases that
entered or left a false-positive bucket (`benign.named`), and, when the
baseline records them (`attack.detected_ids`, written by `record`), attacks
newly detected or newly missed.

Commands
--------
    gate.py check  --baseline B REPORT     gate one classify.py --json-out report
    gate.py record --baseline B REPORT...  write the counts and case ids of
                                           these reports into B

Standard library only.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field

FP_BUCKETS = ["fp-log", "fp-block"]
DETECTED = {"detected", "misattributed", "blocked"}


@dataclass
class GateResult:
    regressed: bool = False
    lines: list[str] = field(default_factory=list)


def _cases(report: dict, label: str) -> dict[str, dict]:
    return {cid: c for cid, c in (report.get("cases") or {}).items() if c.get("label") == label}


def gate(report: dict, baseline: dict) -> GateResult:
    result = GateResult()
    say = result.lines.append
    mode = report.get("mode")
    if not baseline or not isinstance(baseline, dict) or not baseline.get("modes"):
        result.regressed = True
        say(f"BASELINE MISSING: empty baseline for '{mode}' — FAILED (fail-closed)")
        return result
    recorded = (baseline.get("modes") or {}).get(mode)
    if not recorded:
        result.regressed = True
        say(f"BASELINE MISSING: no '{mode}' entry — FAILED (fail-closed)")
        return result

    def fail(text: str) -> None:
        result.regressed = True
        say(f"    * {text}")

    # Corpus SHA & unjudged / 5xx guards.
    base_sha = recorded.get("corpus_sha256") or baseline.get("corpus_sha256")
    now_sha = report.get("corpus_sha256")
    if base_sha and now_sha and base_sha != now_sha:
        fail(f"corpus_sha256 mismatch: {now_sha} != baseline {base_sha}")
    unjudged = int(report.get("unjudged", 0))
    if unjudged > int(recorded.get("max_unjudged", 0)):
        fail(f"unjudged cases regressed: {unjudged} > allowed {int(recorded.get('max_unjudged', 0))}")
    err_5xx = int(report.get("status_5xx", 0))
    if err_5xx > int(recorded.get("max_5xx", 0)):
        fail(f"unexpected 5xx errors: {err_5xx}")

    attack = report["totals"]["attack"]
    benign = report["totals"]["benign"]
    say(f"BASELINE {mode}, per family and per false-positive bucket (no offsets):")
    base_attack_harness = int((recorded["attack"].get("buckets") or {}).get("harness", 0))
    now_attack_harness = int((attack.get("buckets") or {}).get("harness", 0))
    if now_attack_harness > base_attack_harness:
        fail(f"attack harness (unjudged) regressed: {now_attack_harness} > baseline {base_attack_harness}")
    base_benign_harness = int((recorded["benign"].get("buckets") or {}).get("harness", 0))
    now_benign_harness = int((benign.get("buckets") or {}).get("harness", 0))
    if now_benign_harness > base_benign_harness:
        fail(f"benign harness (unjudged) regressed: {now_benign_harness} > baseline {base_benign_harness}")
    if attack["detected"] < recorded["attack"]["detected"]:
        fail(f"attack detections regressed: {attack['detected']} < baseline {recorded['attack']['detected']}")
    families = report.get("by_family_attack") or {}
    for family, expected in sorted((recorded["attack"].get("by_family") or {}).items()):
        fam_now = families.get(family) or {}
        now = fam_now.get("detected", 0)
        now_n = fam_now.get("n", 0)
        exp_n = expected.get("n", 0)
        if now_n < exp_n:
            fail(f"{family}: sample count shrank {now_n} < baseline {exp_n}")
        if now < expected["detected"]:
            fail(f"{family}: detected {now} < baseline {expected['detected']}")
        elif now > expected["detected"]:
            say(f"      {family}: detected {now} > baseline {expected['detected']} (improved)")
    if benign["false_positives"] > recorded["benign"]["false_positives"]:
        fail(f"false positives regressed: {benign['false_positives']} > baseline "
             f"{recorded['benign']['false_positives']}")
    if benign["fp_block"] > recorded["benign"]["fp_block"]:
        fail(f"blocking false positives regressed: {benign['fp_block']} > baseline {recorded['benign']['fp_block']}")
    base_buckets = recorded["benign"].get("buckets") or {}
    for bucket in FP_BUCKETS:
        if bucket not in base_buckets:
            continue
        now = int((benign.get("buckets") or {}).get(bucket, 0))
        if now > base_buckets[bucket]:
            fail(f"benign {bucket}: {now} > baseline {base_buckets[bucket]}")
    if attack["n"] < recorded["attack"]["n"] or benign["n"] < recorded["benign"]["n"]:
        fail(f"corpus shrank: attack {attack['n']} (baseline {recorded['attack']['n']}), "
             f"benign {benign['n']} (baseline {recorded['benign']['n']})")

    # Per case.
    benign_cases = _cases(report, "benign")
    named = recorded["benign"].get("named") or {}
    for bucket in FP_BUCKETS:
        if bucket not in named:
            continue
        now = {cid for cid, c in benign_cases.items() if c.get("bucket") == bucket}
        base = set(named[bucket])
        for cid in sorted(now - base):
            say(f"  + benign {cid:<16} now {bucket}")
        for cid in sorted(base - now):
            say(f"  - benign {cid:<16} no longer {bucket}")
    base_detected = recorded["attack"].get("detected_ids")
    if base_detected is not None:
        now = {cid for cid, c in _cases(report, "attack").items() if c.get("bucket") in DETECTED}
        base = set(base_detected)
        for cid in sorted(now - base):
            say(f"  + attack {cid:<16} newly detected")
        for cid in sorted(base - now):
            say(f"  - attack {cid:<16} no longer detected")
    else:
        say("  (attack cases: the baseline records no ids; `gate.py record` adds them)")

    say(f"  GATE {'FAILED' if result.regressed else 'PASSED'} ({mode} mode)")
    return result


def compare_semantic_vs_full(semantic_report: dict, full_report: dict) -> dict:
    """Compare semantic-only vs full-pipeline detection reports without masking."""
    sem_att = semantic_report.get("totals", {}).get("attack", {})
    full_att = full_report.get("totals", {}).get("attack", {})
    sem_ben = semantic_report.get("totals", {}).get("benign", {})
    full_ben = full_report.get("totals", {}).get("benign", {})
    return {
        "semantic_only": {
            "attack_n": sem_att.get("n", 0),
            "attack_detected": sem_att.get("detected", 0),
            "benign_fp": sem_ben.get("false_positives", 0),
            "unjudged": semantic_report.get("unjudged", 0),
        },
        "full_pipeline": {
            "attack_n": full_att.get("n", 0),
            "attack_detected": full_att.get("detected", 0),
            "benign_fp": full_ben.get("false_positives", 0),
            "unjudged": full_report.get("unjudged", 0),
        },
        "delta_detected": int(full_att.get("detected", 0)) - int(sem_att.get("detected", 0)),
        "delta_fp": int(full_ben.get("false_positives", 0)) - int(sem_ben.get("false_positives", 0)),
    }


def record(baseline: dict, reports: list[dict]) -> list[str]:
    done = []
    for report in reports:
        mode = report["mode"]
        entry = baseline.setdefault("modes", {}).setdefault(mode, {})
        attack = entry.setdefault("attack", {})
        benign = entry.setdefault("benign", {})
        totals = report["totals"]
        attack.update({k: totals["attack"][k] for k in ("n", "detected", "detection_rate", "buckets")})
        attack["by_family"] = {
            fam: {"n": v["n"], "detected": v["detected"]}
            for fam, v in (report.get("by_family_attack") or {}).items()
        }
        attack["detected_ids"] = sorted(
            cid for cid, c in _cases(report, "attack").items() if c.get("bucket") in DETECTED
        )
        benign.update({
            k: totals["benign"][k] for k in ("n", "false_positives", "fp_rate", "fp_block", "fp_block_rate", "buckets")
        })
        benign["named"] = {
            bucket: sorted(cid for cid, c in _cases(report, "benign").items() if c.get("bucket") == bucket)
            for bucket in FP_BUCKETS
            if bucket in totals["benign"]["buckets"]
        }
        done.append(mode)
    return done


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    check = sub.add_parser("check")
    check.add_argument("--baseline", required=True)
    check.add_argument("report")
    rec = sub.add_parser("record")
    rec.add_argument("--baseline", required=True)
    rec.add_argument("reports", nargs="+")
    args = ap.parse_args(argv)
    with open(args.baseline, encoding="utf-8") as fh:
        baseline = json.load(fh)
    if args.cmd == "check":
        with open(args.report, encoding="utf-8") as fh:
            result = gate(json.load(fh), baseline)
        print("\n".join(result.lines))
        return 1 if result.regressed else 0
    reports = []
    for path in args.reports:
        with open(path, encoding="utf-8") as fh:
            reports.append(json.load(fh))
    done = record(baseline, reports)
    with open(args.baseline, "w", encoding="utf-8") as fh:
        json.dump(baseline, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    print(f"recorded {', '.join(done)} into {args.baseline}; update recorded_at / recorded_from "
          "and the _comment, then scripts/capabilities.py render")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
