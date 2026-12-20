#!/usr/bin/env python3
"""Unit & counterexample tests for Q07 cluster/Helm/quota/upgrade fixtures."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_cluster_v5 as q07  # noqa: E402


class ClusterFixtureTests(unittest.TestCase):
    def test_helm_templates_have_split_probes_and_leader_label_selector(self) -> None:
        repo = Path(__file__).resolve().parents[2]
        res = q07.assert_helm_probes_and_leader_service(repo)
        self.assertEqual(res["status"], "PASS", res)

    def test_upgrade_representative_fixtures_present_and_valid(self) -> None:
        repo = Path(__file__).resolve().parents[2]
        res = q07.verify_upgrade_fixtures(repo)
        self.assertEqual(res["status"], "PASS", res)

    def test_counterexample_fake_converged_with_split_upstreams_fails(self) -> None:
        fake_status = {
            "nodes": [
                {"node_id": "a", "in_sync": True, "kinds": [{"kind": "sites", "overridden": False}]},
                {"node_id": "b", "in_sync": True, "kinds": [{"kind": "sites", "overridden": False}]},
                {"node_id": "c", "in_sync": True, "kinds": [{"kind": "sites", "overridden": False}]},
            ]
        }
        res = q07.evaluate_three_node_override(fake_status, {"a": "UPSTREAM-A", "b": "UPSTREAM-B", "c": "UPSTREAM-A"})
        self.assertEqual(res["status"], "FAILED")

    def test_honest_override_status_passes(self) -> None:
        honest_status = {
            "nodes": [
                {"node_id": "a", "in_sync": True, "kinds": [{"kind": "sites", "overridden": False}]},
                {"node_id": "b", "in_sync": False, "kinds": [{"kind": "sites", "overridden": True, "override_reason": "local_toml_override"}]},
                {"node_id": "c", "in_sync": True, "kinds": [{"kind": "sites", "overridden": False}]},
            ]
        }
        res = q07.evaluate_three_node_override(honest_status, {"a": "UPSTREAM-A", "b": "UPSTREAM-B", "c": "UPSTREAM-A"})
        self.assertEqual(res["status"], "PASS")

    def test_counterexample_cluster_quota_exceeded_fails(self) -> None:
        self.assertEqual(q07.evaluate_global_quota_run(10, {"a": 4, "b": 4, "c": 4})["status"], "FAILED")
        self.assertEqual(q07.evaluate_global_quota_run(10, {"a": 4, "b": 3, "c": 3})["status"], "PASS")


if __name__ == "__main__":
    unittest.main()
