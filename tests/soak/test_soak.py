"""Unit checks of the soak verdicts: `python3 tests/soak/test_soak.py`."""

import argparse
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import soak  # noqa: E402


def limits(**overrides: float) -> argparse.Namespace:
    values = {
        "rss_growth_pct_per_hour": 1.0, "rss_min_hours": 1.0, "fd_spread": 64, "error_pct": 0.1,
        "false_positive_pct": 0.5, "block_pct": 95.0, "p99_ms": 250.0, "p99_drift": 2.0,
        "queue_fill": 0.8, "db_max_gib": 0.0,
    }
    values.update(overrides)
    return argparse.Namespace(**values)


def rows(duration_s: float, step_s: float, mib_per_hour: float) -> list[dict]:
    out, t = [], 0.0
    while t <= duration_s:
        out.append({"elapsed_s": t, "rss_kib": (140 + mib_per_hour * t / 3600) * 1024, "fds": 40,
                    "p99_ms": 5.0, "queue_fill_max": 0.0, "queue_drops_total": 0.0,
                    "storage_write_errors_total": 0.0, "db_bytes": None})
        t += step_s
    return out


def memory(checks: list[dict]) -> dict:
    return next(c for c in checks if c["check"] == "memory")


class MemoryVerdict(unittest.TestCase):
    def verdicts(self, duration_s: float, step_s: float, mib_per_hour: float) -> list[dict]:
        total = soak.Window()
        return soak.verdicts(rows(duration_s, step_s, mib_per_hour), total, duration_s, limits())

    def test_a_short_run_reports_the_slope_as_info(self) -> None:
        check = memory(self.verdicts(300, 10, 2.4))
        self.assertEqual(check["result"], "info", check)
        self.assertIn("MiB/h", check["value"])

    def test_a_long_run_fails_on_growth(self) -> None:
        self.assertEqual(memory(self.verdicts(4 * 3600, 60, 2.4))["result"], "fail")

    def test_a_long_flat_run_passes(self) -> None:
        self.assertEqual(memory(self.verdicts(4 * 3600, 60, 0.0))["result"], "pass")


class SoakCounterexampleTests(unittest.TestCase):
    def test_1_short_smoke_never_passes_full_soak(self) -> None:
        r = rows(300, 10, 0.0)
        res = soak.classify_run(r, [], 300.0, 24 * 3600.0, interrupted=False, short_mode=True)
        self.assertEqual(res["classification"], "short_smoke")
        self.assertNotEqual(res["full_soak_verdict"], "PASS")

    def test_2_interrupted_run_fails(self) -> None:
        r = rows(3600, 60, 0.0)
        res = soak.classify_run(r, [], 3600.0, 24 * 3600.0, interrupted=True, short_mode=False)
        self.assertEqual(res["classification"], "interrupted")
        self.assertEqual(res["full_soak_verdict"], "FAILED")

    def test_3_counter_reset_is_detected_and_fails(self) -> None:
        r = rows(600, 60, 0.0)
        r[2]["queue_drops_total"] = 10.0
        for row in r[3:]:
            row["queue_drops_total"] = 1.0
        self.assertEqual(soak.detect_counter_resets(r), 1)
        checks = soak.verdicts(r, soak.Window(), 600.0, limits())
        mono = next(c for c in checks if c["check"] == "counter monotonicity")
        self.assertEqual(mono["result"], "fail")

    def test_4_scrape_gap_is_detected_and_fails(self) -> None:
        r = rows(600, 60, 0.0)
        r.pop(4)
        r.pop(4)
        r.pop(4)
        self.assertGreaterEqual(soak.detect_scrape_gaps(r), 1)
        checks = soak.verdicts(r, soak.Window(), 600.0, limits())
        cont = next(c for c in checks if c["check"] == "scrape continuity")
        self.assertEqual(cont["result"], "fail")

    def test_5_benign_404_is_counted_as_refused_and_no_data_never_passes(self) -> None:
        total = soak.Window()
        total.counts["benign.404"] = 50
        total.counts["benign.ok"] = 50
        checks = soak.verdicts(rows(600, 60, 0.0), total, 600.0, limits())
        benign_check = next(c for c in checks if c["check"] == "benign refused")
        self.assertEqual(benign_check["result"], "fail")
        no_data = soak.classify_run([], [], 0.0, 3600.0)
        self.assertEqual(no_data["classification"], "no_data")
        self.assertNotEqual(no_data["full_soak_verdict"], "PASS")

    def test_6_missing_telemetry_in_24h_run_fails(self) -> None:
        r = [{"elapsed_s": float(t), "rss_kib": None, "fds": None, "p99_ms": 5.0,
              "queue_fill_max": None, "queue_drops_total": None,
              "storage_write_errors_total": None, "db_bytes": None}
             for t in range(60, 86401, 60)]
        total = soak.Window()
        total.counts["benign.ok"] = 900
        total.counts["attack.blocked"] = 100
        total.latency.add(5.0)
        checks = soak.verdicts(r, total, 86400.0, limits(db_max_gib=2.0))
        res = soak.classify_run(r, checks, 86400.0, 86400.0, interrupted=False, short_mode=False)
        self.assertEqual(res["classification"], "full_run")
        self.assertEqual(res["full_soak_verdict"], "FAILED")
        self.assertTrue(any(f.startswith("missing_telemetry:") for f in res["failed_checks"]))


if __name__ == "__main__":
    unittest.main()
