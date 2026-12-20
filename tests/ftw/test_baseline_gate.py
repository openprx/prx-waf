#!/usr/bin/env python3
"""Unit tests of baseline_gate.py (A07). Run from the repository root:

    python3 -m unittest discover -s tests/ftw -p 'test_*.py'
"""

import copy
import unittest

import baseline_gate as bg


def report(buckets: dict, ids: dict | None = None, mode: str = "cloud", pl: int = 2) -> dict:
    failures = {b: [{"id": tid} for tid in (ids or {}).get(b, [])] for b in bg.BUCKETS}
    failed = sum(buckets.values())
    return {
        "mode": mode, "paranoia": pl, "run": 100, "passed": 100 - failed, "failed": failed,
        "pass_rate": float(100 - failed), "buckets": buckets, "failures": failures,
    }


BASE_BUCKETS = {"over-block": 10, "missed-detection": 10, "not-implemented": 5, "paranoia-scope": 5, "harness": 1}


def baseline(failed_ids: dict | None = None) -> dict:
    entry = {"run": 100, "passed": 69, "failed": 31, "pass_rate": 69.0, "buckets": dict(BASE_BUCKETS)}
    if failed_ids is not None:
        entry["failed_ids"] = failed_ids
    return {"tolerance": 5, "modes": {"cloud": {"results": {"PL2": entry}}}}


class GateTest(unittest.TestCase):
    def test_the_recorded_run_passes(self):
        self.assertFalse(bg.gate(report(dict(BASE_BUCKETS)), baseline()).regressed)

    def test_no_offset_between_buckets(self):
        # Three new over-blocks, three fewer missed detections: the total is
        # unchanged, which the old total-only gate let through.
        moved = dict(BASE_BUCKETS, **{"over-block": 13, "missed-detection": 7})
        result = bg.gate(report(moved), baseline())
        self.assertTrue(result.regressed)
        self.assertTrue(any("over-block" in line and "REGRESSED" in line for line in result.lines))

    def test_each_bucket_has_its_own_tolerance(self):
        within = dict(BASE_BUCKETS, **{"over-block": 12, "harness": 2})
        self.assertFalse(bg.gate(report(within), baseline()).regressed)
        # not-implemented follows from the rule set alone: no slack.
        one_more = dict(BASE_BUCKETS, **{"not-implemented": 6})
        self.assertTrue(bg.gate(report(one_more), baseline()).regressed)
        # The file can set the tolerances.
        base = baseline()
        base["bucket_tolerance"] = {"not-implemented": 1}
        self.assertFalse(bg.gate(report(one_more), base).regressed)

    def test_the_total_is_still_gated(self):
        base = baseline()
        base["tolerance"] = 0
        base["bucket_tolerance"] = {b: 5 for b in bg.BUCKETS}
        grown = dict(BASE_BUCKETS, **{"over-block": 11})
        self.assertTrue(bg.gate(report(grown), base).regressed)

    def test_a_missing_entry_fails_closed(self):
        result = bg.gate(report(dict(BASE_BUCKETS), pl=4), baseline())
        self.assertTrue(result.regressed)
        self.assertIn("BASELINE MISSING", result.lines[0])

    def test_counterexample_four_groups_missing_100_samples_fail(self):
        base = {
            "tolerance": 5,
            "modes": {
                "log": {"results": {"PL1": {"run": 500, "passed": 480, "failed": 20, "buckets": dict(BASE_BUCKETS)},
                                    "PL2": {"run": 500, "passed": 470, "failed": 30, "buckets": dict(BASE_BUCKETS)}}},
                "cloud": {"results": {"PL1": {"run": 500, "passed": 480, "failed": 20, "buckets": dict(BASE_BUCKETS)},
                                      "PL2": {"run": 500, "passed": 470, "failed": 30, "buckets": dict(BASE_BUCKETS)}}},
            },
        }
        for mode in ("log", "cloud"):
            for pl in (1, 2):
                shrunk = report(dict(BASE_BUCKETS), mode=mode, pl=pl)
                shrunk["run"] = 400
                res = bg.gate(shrunk, base)
                self.assertTrue(res.regressed, f"{mode}/PL{pl} shrunk run must fail")
                self.assertTrue(any("CORPUS SHRANK" in line for line in res.lines))

    def test_counterexample_unjudged_spike_fails(self):
        for mode in ("log", "cloud"):
            base = baseline()
            base["modes"][mode] = copy.deepcopy(base["modes"]["cloud"])
            rep = report(dict(BASE_BUCKETS, unjudged=10), mode=mode, pl=2)
            rep["unjudged"] = 10
            res = bg.gate(rep, base)
            self.assertTrue(res.regressed, f"{mode} +10 unjudged must fail")
            self.assertTrue(any("UNJUDGED" in line for line in res.lines))

    def test_counterexample_empty_baseline_fails(self):
        res = bg.gate(report(dict(BASE_BUCKETS)), {})
        self.assertTrue(res.regressed)

    def test_per_test_diff(self):
        base_ids = {"over-block": ["942100-1", "942100-10"], "missed-detection": ["932100-2"]}
        now_ids = {"over-block": ["942100-10", "941100-3"], "harness": ["932100-2"]}
        result = bg.gate(report(dict(BASE_BUCKETS), now_ids), baseline(base_ids))
        text = "\n".join(result.lines)
        self.assertIn("1 new failure(s), 1 new pass(es), 1 moved bucket", text)
        self.assertIn("+ 941100-3", text)
        self.assertIn("- 942100-1 ", text)
        self.assertIn("~ 932100-2         missed-detection -> harness", text)

    def test_without_ids_the_diff_says_how_to_record_them(self):
        text = "\n".join(bg.gate(report(dict(BASE_BUCKETS)), baseline()).lines)
        self.assertIn("baseline_gate.py record", text)


class RecordTest(unittest.TestCase):
    def test_record_writes_counts_and_sorted_ids_and_keeps_the_rest(self):
        base = baseline()
        base["modes"]["cloud"]["_comment"] = ["kept"]
        ids = {"over-block": ["942100-10", "942100-9", "920100-1"]}
        done = bg.record(base, [report(dict(BASE_BUCKETS), ids)])
        self.assertEqual(done, ["cloud/PL2"])
        entry = base["modes"]["cloud"]["results"]["PL2"]
        self.assertEqual(entry["failed_ids"]["over-block"], ["920100-1", "942100-9", "942100-10"])
        self.assertEqual(entry["failed_ids"]["harness"], [])
        self.assertEqual(base["modes"]["cloud"]["_comment"], ["kept"])
        # A recorded run gates clean against itself, diff included.
        again = bg.gate(report(dict(BASE_BUCKETS), ids), copy.deepcopy(base))
        self.assertFalse(again.regressed)
        self.assertIn("0 new failure(s), 0 new pass(es), 0 moved bucket", "\n".join(again.lines))


if __name__ == "__main__":
    unittest.main()
