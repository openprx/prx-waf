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


if __name__ == "__main__":
    unittest.main()
