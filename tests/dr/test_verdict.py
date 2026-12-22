#!/usr/bin/env python3
"""7 mandatory negative-control counterexample tests for Q03 DR verdict engine."""

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verdict as dr  # noqa: E402


def healthy_drill() -> dict:
    return {
        "expected_marker": "UPSTREAM-A-OK",
        "expected_status": 200,
        "fault_injected_at_s": 10.0,
        "max_rto_secs": 30.0,
        "max_allowed_lost_writes": 0,
        "probes": [
            {"t_s": 5.0, "status": 200, "body": "UPSTREAM-A-OK", "ready_status": 200},
            {"t_s": 12.0, "status": 503, "body": "failover", "ready_status": 503},
            {"t_s": 15.5, "status": 200, "body": "UPSTREAM-A-OK", "ready_status": 200},
        ],
        "writeback": {
            "succeeded": True,
            "entry": "http://admin:9090",
            "readback_nodes": [
                {"node_id": "node-b", "matched": True},
                {"node_id": "node-c", "matched": True},
            ],
        },
        "watermark": {
            "max_written_seq": 100,
            "max_recovered_seq": 100,
        },
    }


class DrVerdictCounterexampleTests(unittest.TestCase):
    def test_healthy_drill_passes_with_exact_rto_and_rpo(self) -> None:
        res = dr.evaluate_drill(healthy_drill())
        self.assertEqual(res["verdict"], "PASS", res)
        self.assertEqual(res["rto_secs"], 5.5)
        self.assertEqual(res["rpo_lost_writes"], 0)

    def test_1_persistent_404_fails(self) -> None:
        d = healthy_drill()
        d["probes"] = [{"t_s": 15.0, "status": 404, "body": "Not Found", "ready_status": 200}]
        self.assertEqual(dr.evaluate_drill(d)["verdict"], "FAILED")

    def test_2_persistent_503_fails(self) -> None:
        d = healthy_drill()
        d["probes"] = [{"t_s": 15.0, "status": 503, "body": "Service Unavailable", "ready_status": 503}]
        self.assertEqual(dr.evaluate_drill(d)["verdict"], "FAILED")

    def test_3_malformed_status_string_fails(self) -> None:
        d = healthy_drill()
        d["probes"].append({"t_s": 16.0, "status": "000", "body": "UPSTREAM-A-OK", "ready_status": 200})
        res = dr.evaluate_drill(d)
        self.assertEqual(res["verdict"], "FAILED")
        self.assertEqual(res["malformed_statuses"], 1)

    def test_4_missing_business_marker_body_fails(self) -> None:
        d = healthy_drill()
        for p in d["probes"]:
            p["body"] = "wrong-upstream-body"
        self.assertEqual(dr.evaluate_drill(d)["verdict"], "FAILED")

    def test_5_missing_writeback_fails(self) -> None:
        d = healthy_drill()
        del d["writeback"]
        self.assertEqual(dr.evaluate_drill(d)["verdict"], "FAILED")

    def test_6_missing_watermark_fails(self) -> None:
        d = healthy_drill()
        del d["watermark"]
        res = dr.evaluate_drill(d)
        self.assertEqual(res["verdict"], "FAILED")
        self.assertIsNone(res["rpo_lost_writes"])

    def test_7_known_lost_writes_is_computed_and_fails_zero_rpo(self) -> None:
        d = healthy_drill()
        d["watermark"] = {"max_written_seq": 100, "max_recovered_seq": 97}
        res = dr.evaluate_drill(d)
        self.assertEqual(res["rpo_lost_writes"], 3)
        self.assertEqual(res["verdict"], "FAILED")

    def test_8_missing_fault_time_fails(self) -> None:
        d = healthy_drill()
        del d["fault_injected_at_s"]
        res = dr.evaluate_drill(d)
        self.assertEqual(res["verdict"], "FAILED")

    def test_9_single_node_readback_fails(self) -> None:
        d = healthy_drill()
        d["writeback"]["readback_nodes"].pop()
        res = dr.evaluate_drill(d)
        self.assertEqual(res["verdict"], "FAILED")


if __name__ == "__main__":
    unittest.main()
