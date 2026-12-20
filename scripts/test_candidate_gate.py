#!/usr/bin/env python3
"""Unit & negative-control counterexample tests for Q08 candidate gate."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import candidate_gate as cg  # noqa: E402


class CandidateGateTests(unittest.TestCase):
    def test_repo_scope_check_passes(self) -> None:
        repo = Path(__file__).resolve().parents[1]
        res = cg.scope_check(repo)
        self.assertEqual(res["status"], "PASS", res)

    def test_counterexample_missing_deliverable_fails_scope_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            m = root / "manifest.json"
            m.write_text(json.dumps({"components": [{"slug": "x", "files": ["does/not/exist.rs"]}]}), encoding="utf-8")
            res = cg.scope_check(root, m)
            self.assertEqual(res["status"], "FAILED")

    def test_counterexample_mixed_sha_fails(self) -> None:
        res = cg.aggregate_evidence(
            "aaaa1111",
            [
                {"batch": "V1", "sha": "aaaa1111", "status": "PASS", "raw_artifact": "v1.json"},
                {"batch": "V2", "sha": "bbbb2222", "status": "PASS", "raw_artifact": "v2.json"},
            ],
        )
        self.assertEqual(res["status"], "FAILED")
        self.assertTrue(any("mixed SHA" in e for e in res["errors"]))

    def test_counterexample_skipped_or_not_executed_never_counts_as_pass(self) -> None:
        res = cg.aggregate_evidence(
            "aaaa1111",
            [
                {"batch": "V1", "sha": "aaaa1111", "status": "PASS", "raw_artifact": "v1.json"},
                {"batch": "V6", "sha": "aaaa1111", "status": "SKIPPED"},
            ],
        )
        self.assertEqual(res["status"], "NOT_EXECUTED")
        self.assertEqual(res["counts"]["PASS"], 1)
        self.assertEqual(res["counts"]["NOT_EXECUTED"], 1)

    def test_counterexample_pass_without_raw_artifact_or_with_secret_leak_fails(self) -> None:
        no_raw = cg.aggregate_evidence("aaaa1111", [{"batch": "V1", "sha": "aaaa1111", "status": "PASS"}])
        self.assertEqual(no_raw["status"], "FAILED")
        leaked = cg.aggregate_evidence(
            "aaaa1111",
            [{
                "batch": "V1",
                "sha": "aaaa1111",
                "status": "PASS",
                "raw_artifact": "v1.log",
                "raw_text": "-----BEGIN PRIVATE KEY-----\nabc",
            }],
        )
        self.assertEqual(leaked["status"], "FAILED")
        self.assertTrue(any("secret leak" in e for e in leaked["errors"]))


if __name__ == "__main__":
    unittest.main()
