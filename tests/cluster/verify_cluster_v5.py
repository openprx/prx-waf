#!/usr/bin/env python3
"""Q07: Cluster effective-state, global quota, tenant isolation, Helm K8s probes, and upgrade fixture verifier."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def assert_helm_probes_and_leader_service(repo_root: Path) -> dict:
    """Inspect Helm templates to guarantee split probes and dynamic leader selector."""
    errors: list[str] = []
    tpl_dir = repo_root / "deploy/helm/prx-waf/templates"
    sts = (tpl_dir / "_statefulset.tpl").read_text(encoding="utf-8")
    svc = (tpl_dir / "service.yaml").read_text(encoding="utf-8")
    rbac = tpl_dir / "rbac.yaml"

    if "path: /livez" not in sts:
        errors.append("_statefulset.tpl livenessProbe must target /livez (not DB-bound /health)")
    if "path: /startupz" not in sts:
        errors.append("_statefulset.tpl startupProbe must target /startupz")
    if "path: /readyz" not in sts:
        errors.append("_statefulset.tpl readinessProbe must target /readyz")
    if "timeoutSeconds:" not in sts:
        errors.append("_statefulset.tpl probes must specify explicit timeoutSeconds")
    if "preStop:" not in sts:
        errors.append("_statefulset.tpl must define lifecycle.preStop graceful drain")
    if "prx-waf.sylvode.org/cluster-role: main" not in svc:
        errors.append("service.yaml -admin Service must select prx-waf.sylvode.org/cluster-role: main")
    if not rbac.exists() or "verbs: [\"get\", \"patch\"]" not in rbac.read_text(encoding="utf-8"):
        errors.append("rbac.yaml must grant least-privilege pod get/patch for dynamic leader labeling")

    return {"status": "PASS" if not errors else "FAILED", "errors": errors}


def evaluate_three_node_override(policy_status: dict, upstream_markers_by_node: dict[str, str]) -> dict:
    """Verify that a node serving a different upstream via local TOML override is NEVER reported in_sync."""
    errors: list[str] = []
    nodes = policy_status.get("nodes") or []
    if len(nodes) < 3:
        return {"status": "FAILED", "errors": ["expected at least 3 nodes in cluster policy_status"]}

    # If markers disagree across nodes, at least one node MUST report in_sync == False & overridden == True.
    distinct_markers = set(upstream_markers_by_node.values())
    if len(distinct_markers) > 1:
        any_overridden = any(
            (not n.get("in_sync")) and any(k.get("overridden") for k in (n.get("kinds") or []))
            for n in nodes
        )
        if not any_overridden:
            errors.append(
                f"fake convergence detected: nodes serve differing upstreams {upstream_markers_by_node} "
                "yet policy_status reported all nodes in_sync without override"
            )
    return {"status": "PASS" if not errors else "FAILED", "errors": errors}


def evaluate_global_quota_run(limit: int, node_allowed_counts: dict[str, int], degraded_amplified: bool = False) -> dict:
    total_allowed = sum(node_allowed_counts.values())
    errors: list[str] = []
    if total_allowed > limit:
        errors.append(f"cluster quota exceeded strict limit: allowed={total_allowed} > limit={limit}")
    if degraded_amplified:
        errors.append("degraded partition silently amplified global budget")
    return {"status": "PASS" if not errors else "FAILED", "total_allowed": total_allowed, "limit": limit, "errors": errors}


def evaluate_listener_conflict_recovery(conflict_probes: dict, recovered_probes: dict) -> dict:
    """Verify boot/dynamic listener conflict fails startupz+readyz while livez stays 200, then recovers."""
    errors: list[str] = []
    if conflict_probes.get("livez") != 200:
        errors.append(f"during listener conflict livez={conflict_probes.get('livez')} != 200")
    if conflict_probes.get("startupz") != 503:
        errors.append(f"during listener conflict startupz={conflict_probes.get('startupz')} != 503")
    if conflict_probes.get("readyz") != 503:
        errors.append(f"during listener conflict readyz={conflict_probes.get('readyz')} != 503")
    if recovered_probes.get("livez") != 200:
        errors.append(f"after recovery livez={recovered_probes.get('livez')} != 200")
    if recovered_probes.get("startupz") != 200:
        errors.append(f"after recovery startupz={recovered_probes.get('startupz')} != 200")
    if recovered_probes.get("readyz") != 200:
        errors.append(f"after recovery readyz={recovered_probes.get('readyz')} != 200")
    if recovered_probes.get("traffic_status") != 200:
        errors.append(f"after recovery traffic_status={recovered_probes.get('traffic_status')} != 200")
    return {"status": "PASS" if not errors else "FAILED", "errors": errors}


def evaluate_tenant_cache_isolation(
    after_site_purge: dict[str, str],
    after_tenant_purge: dict[str, str],
) -> dict:
    """Verify site purge clears only the target host and tenant purge clears only the target tenant."""
    errors: list[str] = []
    if after_site_purge.get("target_site") != "MISS":
        errors.append(f"target_site after host purge expected MISS, got {after_site_purge.get('target_site')}")
    if after_site_purge.get("sibling_site") != "HIT":
        errors.append(f"sibling_site after host purge expected HIT, got {after_site_purge.get('sibling_site')}")
    if after_site_purge.get("other_tenant_site") != "HIT":
        errors.append(
            f"other_tenant_site after host purge expected HIT, got {after_site_purge.get('other_tenant_site')}"
        )
    if after_tenant_purge.get("sibling_site") != "MISS":
        errors.append(f"sibling_site after tenant purge expected MISS, got {after_tenant_purge.get('sibling_site')}")
    if after_tenant_purge.get("other_tenant_site") != "HIT":
        errors.append(
            f"other_tenant_site after tenant purge expected HIT, got {after_tenant_purge.get('other_tenant_site')}"
        )
    return {"status": "PASS" if not errors else "FAILED", "errors": errors}


def verify_upgrade_fixtures(repo_root: Path) -> dict:
    errors: list[str] = []
    for ver in ("0.3.2", "0.4.1"):
        p = repo_root / "tests/fixtures/upgrades" / ver / "manifest.json"
        if not p.is_file():
            errors.append(f"missing representative upgrade fixture: {p}")
            continue
        data = json.loads(p.read_text(encoding="utf-8"))
        for key in ("version", "schema_head", "representative_tables", "erasure_watermark_expected"):
            if key not in data:
                errors.append(f"fixture {ver} missing required field '{key}'")
    return {"status": "PASS" if not errors else "FAILED", "errors": errors}


def main() -> int:
    repo = Path(__file__).resolve().parents[2]
    helm = assert_helm_probes_and_leader_service(repo)
    fixtures = verify_upgrade_fixtures(repo)
    report = {"helm_probes_and_leader": helm, "upgrade_fixtures": fixtures}
    print(json.dumps(report, indent=2))
    return 0 if (helm["status"] == "PASS" and fixtures["status"] == "PASS") else 1


if __name__ == "__main__":
    sys.exit(main())
