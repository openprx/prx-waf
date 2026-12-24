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

    def _write_artifact(
        self,
        directory: Path,
        name: str,
        content: dict | str | None = None,
        batch: str | None = None,
        sha: str = "aaaa1111",
    ) -> str:
        p = directory / name
        if content is None:
            inferred = batch or name.split(".")[0].upper()
            p.write_text(
                json.dumps({"ok": True, "batch": inferred, "sha": sha, "status": "PASS"}) + "\n",
                encoding="utf-8",
            )
        elif isinstance(content, dict):
            p.write_text(json.dumps(content) + "\n", encoding="utf-8")
        else:
            p.write_text(content, encoding="utf-8")
        return str(p)

    def test_all_eight_valid_batches_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            records = [
                {
                    "batch": f"V{i}",
                    "sha": "aaaa1111",
                    "status": "PASS",
                    "raw_artifact": self._write_artifact(root, f"v{i}.json"),
                }
                for i in range(1, 9)
            ]
            res = cg.aggregate_evidence("aaaa1111", records)
            self.assertEqual(res["status"], "PASS", res)
            self.assertEqual(res["counts"]["PASS"], 8)
            self.assertEqual(res["missing_batches"], [])

    def test_counterexample_single_batch_never_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            art = self._write_artifact(root, "v1.json")
            res = cg.aggregate_evidence(
                "aaaa1111",
                [{"batch": "V1", "sha": "aaaa1111", "status": "PASS", "raw_artifact": art}],
            )
            self.assertNotEqual(res["status"], "PASS")
            self.assertEqual(len(res["missing_batches"]), 7)

    def test_counterexample_nonexistent_or_non_evidence_artifact_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = cg.aggregate_evidence(
                "aaaa1111",
                [{"batch": "V1", "sha": "aaaa1111", "status": "PASS", "raw_artifact": str(root / "missing.json")}],
            )
            self.assertEqual(missing["status"], "FAILED")
            code_file = self._write_artifact(root, "not_evidence.py", "print('hi')\n")
            non_ev = cg.aggregate_evidence(
                "aaaa1111",
                [{"batch": "V1", "sha": "aaaa1111", "status": "PASS", "raw_artifact": code_file}],
            )
            self.assertEqual(non_ev["status"], "FAILED")

    def test_counterexample_mixed_sha_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            res = cg.aggregate_evidence(
                "aaaa1111",
                [
                    {"batch": "V1", "sha": "aaaa1111", "status": "PASS", "raw_artifact": self._write_artifact(root, "v1.json")},
                    {"batch": "V2", "sha": "bbbb2222", "status": "PASS", "raw_artifact": self._write_artifact(root, "v2.json")},
                ],
            )
            self.assertEqual(res["status"], "FAILED")
            self.assertTrue(any("mixed SHA" in e for e in res["errors"]))

    def test_counterexample_skipped_or_not_executed_never_counts_as_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            res = cg.aggregate_evidence(
                "aaaa1111",
                [
                    {"batch": "V1", "sha": "aaaa1111", "status": "PASS", "raw_artifact": self._write_artifact(root, "v1.json")},
                    {"batch": "V6", "sha": "aaaa1111", "status": "SKIPPED"},
                ],
            )
            self.assertEqual(res["status"], "NOT_EXECUTED")
            self.assertEqual(res["counts"]["PASS"], 1)
            self.assertEqual(res["counts"]["NOT_EXECUTED"], 1)

    def test_counterexample_pass_without_raw_artifact_or_with_secret_leak_fails(self) -> None:
        no_raw = cg.aggregate_evidence("aaaa1111", [{"batch": "V1", "sha": "aaaa1111", "status": "PASS"}])
        self.assertEqual(no_raw["status"], "FAILED")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leaked_path = self._write_artifact(root, "v1.log", "-----BEGIN PRIVATE KEY-----\nabc\n")
            leaked = cg.aggregate_evidence(
                "aaaa1111",
                [{
                    "batch": "V1",
                    "sha": "aaaa1111",
                    "status": "PASS",
                    "raw_artifact": leaked_path,
                }],
            )
            self.assertEqual(leaked["status"], "FAILED")
            self.assertTrue(any("secret leak" in e for e in leaked["errors"]))

    def test_counterexample_reused_artifact_and_inner_mismatch_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shared = self._write_artifact(root, "v1.json", batch="V1", sha="aaaa1111")
            reused = cg.aggregate_evidence(
                "aaaa1111",
                [{"batch": f"V{i}", "sha": "aaaa1111", "status": "PASS", "raw_artifact": shared} for i in range(1, 9)],
            )
            self.assertEqual(reused["status"], "FAILED")

            wrong_records = [
                {
                    "batch": f"V{i}",
                    "sha": "aaaa1111",
                    "status": "PASS",
                    "raw_artifact": self._write_artifact(
                        root, f"bad_v{i}.json", content={"batch": "V0", "sha": "deadbeef", "status": "FAILED"}
                    ),
                }
                for i in range(1, 9)
            ]
            wrong = cg.aggregate_evidence("aaaa1111", wrong_records)
            self.assertEqual(wrong["status"], "FAILED")
            self.assertEqual(wrong["counts"]["FAILED"], 8)


if __name__ == "__main__":
    unittest.main()
