#!/usr/bin/env python3
"""Unit tests for Q02 DB test discovery and zero-skip gate."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_db_suite as q02  # noqa: E402


class DbSuiteGateTest(unittest.TestCase):
    def test_discovers_all_required_waf_api_targets(self) -> None:
        repo = Path(__file__).resolve().parents[2]
        discovered = q02.discover_ignored_tests(repo)
        ok, errors = q02.validate_manifest(discovered)
        self.assertTrue(ok, errors)
        waf_api_tests = [t for t in discovered if t["crate"] == "waf-api"]
        self.assertGreaterEqual(len(waf_api_tests), 23)

    def test_counterexample_missing_target_fails(self) -> None:
        verdict = q02.judge_suite_results(
            ["db_tuning", "db_privacy"],
            [{"target": "db_tuning", "exit_code": 0, "passed": 2, "failed": 0}],
        )
        self.assertEqual(verdict["status"], "FAILED")
        self.assertTrue(any("db_privacy" in f for f in verdict["failures"]))

    def test_counterexample_silent_zero_pass_skip_fails(self) -> None:
        verdict = q02.judge_suite_results(
            ["db_tuning"],
            [{"target": "db_tuning", "exit_code": 0, "passed": 0, "failed": 0, "filtered": 3}],
        )
        self.assertEqual(verdict["status"], "FAILED")
        self.assertTrue(any("silent skip" in f for f in verdict["failures"]))

    def test_all_executed_and_passed_succeeds(self) -> None:
        verdict = q02.judge_suite_results(
            ["db_tuning", "db_privacy"],
            [
                {"target": "db_tuning", "exit_code": 0, "passed": 2, "failed": 0},
                {"target": "db_privacy", "exit_code": 0, "passed": 3, "failed": 0},
            ],
        )
        self.assertEqual(verdict["status"], "PASS")


if __name__ == "__main__":
    unittest.main()
