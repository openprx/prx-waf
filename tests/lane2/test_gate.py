#!/usr/bin/env python3
"""Unit tests of gate.py (A07). Run from the repository root:

    python3 -m unittest discover -s tests/lane2 -p 'test_*.py'
"""

import copy
import unittest

import gate


def case(label: str, bucket: str) -> dict:
    return {"label": label, "bucket": bucket}


def report(detected_by_family: dict, benign_buckets: dict, cases: dict) -> dict:
    detected = sum(detected_by_family.values())
    return {
        "mode": "shadow",
        "totals": {
            "attack": {"n": 4, "detected": detected, "detection_rate": 25.0 * detected,
                       "buckets": {"detected": detected, "blind": 4 - detected}},
            "benign": {"n": 4, "false_positives": benign_buckets.get("fp-log", 0) + benign_buckets.get("fp-block", 0),
                       "fp_rate": 0.0, "fp_block": benign_buckets.get("fp-block", 0), "fp_block_rate": 0.0,
                       "buckets": benign_buckets},
        },
        "by_family_attack": {fam: {"n": 2, "detected": n} for fam, n in detected_by_family.items()},
        "cases": cases,
    }


BASE_CASES = {
    "a-1": case("attack", "detected"), "a-2": case("attack", "blind"),
    "a-3": case("attack", "detected"), "a-4": case("attack", "blind"),
    "b-1": case("benign", "fp-log"), "b-2": case("benign", "clean"),
    "b-3": case("benign", "clean"), "b-4": case("benign", "clean"),
}
BASE = report({"rce": 1, "xss": 1}, {"clean": 3, "fp-log": 1, "fp-block": 0}, BASE_CASES)


def baseline() -> dict:
    out: dict = {"modes": {}}
    gate.record(out, [copy.deepcopy(BASE)])
    return out


class GateTest(unittest.TestCase):
    def test_the_recorded_run_passes_with_an_empty_diff(self):
        result = gate.gate(copy.deepcopy(BASE), baseline())
        self.assertFalse(result.regressed, result.lines)
        self.assertFalse(any(line.startswith("  +") or line.startswith("  -") for line in result.lines))

    def test_no_offset_between_families(self):
        cases = dict(BASE_CASES, **{"a-1": case("attack", "blind"), "a-4": case("attack", "detected")})
        traded = report({"rce": 0, "xss": 2}, {"clean": 3, "fp-log": 1, "fp-block": 0}, cases)
        result = gate.gate(traded, baseline())
        self.assertTrue(result.regressed)
        text = "\n".join(result.lines)
        self.assertIn("rce: detected 0 < baseline 1", text)
        self.assertIn("- attack a-1", text)
        self.assertIn("+ attack a-4", text)

    def test_no_offset_between_false_positive_buckets(self):
        # The fp-log turned into a fp-block: same false-positive total, worse.
        cases = dict(BASE_CASES, **{"b-1": case("benign", "fp-block")})
        worse = report({"rce": 1, "xss": 1}, {"clean": 3, "fp-log": 0, "fp-block": 1}, cases)
        result = gate.gate(worse, baseline())
        self.assertTrue(result.regressed)
        text = "\n".join(result.lines)
        self.assertIn("blocking false positives regressed", text)
        self.assertRegex(text, r"\+ benign b-1 +now fp-block")
        self.assertRegex(text, r"- benign b-1 +no longer fp-log")

    def test_a_baseline_without_attack_ids_says_how_to_record_them(self):
        base = baseline()
        del base["modes"]["shadow"]["attack"]["detected_ids"]
        text = "\n".join(gate.gate(copy.deepcopy(BASE), base).lines)
        self.assertIn("gate.py record", text)

    def test_a_shrunk_corpus_fails(self):
        smaller = copy.deepcopy(BASE)
        smaller["totals"]["benign"]["n"] = 3
        self.assertTrue(gate.gate(smaller, baseline()).regressed)

    def test_counterexample_missing_baseline_fails_closed(self):
        self.assertTrue(gate.gate(copy.deepcopy(BASE), {}).regressed)
        base = baseline()
        other = copy.deepcopy(BASE)
        other["mode"] = "enforce"
        self.assertTrue(gate.gate(other, base).regressed)

    def test_counterexample_unjudged_and_family_shrink_fail(self):
        with_unjudged = copy.deepcopy(BASE)
        with_unjudged["unjudged"] = 10
        self.assertTrue(gate.gate(with_unjudged, baseline()).regressed)
        with_benign_harness = copy.deepcopy(BASE)
        with_benign_harness["totals"]["benign"]["buckets"]["clean"] = 2
        with_benign_harness["totals"]["benign"]["buckets"]["harness"] = 1
        res_ben = gate.gate(with_benign_harness, baseline())
        self.assertTrue(res_ben.regressed, res_ben.lines)
        self.assertIn("benign harness", "\n".join(res_ben.lines))
        with_attack_harness = copy.deepcopy(BASE)
        with_attack_harness["totals"]["attack"]["buckets"]["blind"] = 1
        with_attack_harness["totals"]["attack"]["buckets"]["harness"] = 1
        res_att = gate.gate(with_attack_harness, baseline())
        self.assertTrue(res_att.regressed, res_att.lines)
        self.assertIn("attack harness", "\n".join(res_att.lines))
        shrunk_fam = copy.deepcopy(BASE)
        shrunk_fam["by_family_attack"]["rce"]["n"] = 1
        self.assertTrue(gate.gate(shrunk_fam, baseline()).regressed)

    def test_semantic_vs_full_pipeline_compare(self):
        full = copy.deepcopy(BASE)
        full["totals"]["attack"]["detected"] = 4
        diff = gate.compare_semantic_vs_full(BASE, full)
        self.assertEqual(diff["delta_detected"], 2)


if __name__ == "__main__":
    unittest.main()
