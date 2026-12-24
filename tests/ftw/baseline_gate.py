#!/usr/bin/env python3
"""The CRS regression gate against tests/ftw/baseline.json (A07).

The gate used to compare one number, the total of failed tests, with the
baseline total plus a tolerance of 5. A run that traded three new over-blocks
for three fixed missed detections passed it unchanged, and a run could gain up
to five failures of any kind. It now gates every failure bucket on its own:

  * each bucket (over-block, missed-detection, not-implemented, paranoia-scope,
    harness) may not exceed its baseline count plus that bucket's tolerance;
    a gain in one bucket is never offset by a loss in another;
  * the total may still not exceed the baseline total plus `tolerance`.

Tolerances: `bucket_tolerance` in baseline.json, else DEFAULT_BUCKET_TOLERANCE.
not-implemented and paranoia-scope follow from the rule set and the corpus
alone and get none; the three buckets a run can move by timing get a little.

When the baseline records the failing test ids (`failed_ids`, written by
`record`), the gate also prints the per-test diff: new failures, new passes and
tests that moved between buckets. The diff is information, the counts are the
gate.

Commands
--------
    baseline_gate.py check  --baseline B REPORT     gate one classify.py report
    baseline_gate.py record --baseline B REPORT...  write counts and test ids
                                                    of these reports into B

REPORT is the `--json-out` file of classify.py (CI uploads them as
`report-plN.json`). Standard library only.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field

BUCKETS = ["over-block", "missed-detection", "not-implemented", "paranoia-scope", "harness", "unjudged"]
DEFAULT_BUCKET_TOLERANCE = {
    "over-block": 2,
    "missed-detection": 2,
    "not-implemented": 0,
    "paranoia-scope": 0,
    "harness": 1,
    "unjudged": 0,
}


def test_key(tid: str) -> tuple:
    """Sort `942100-12` numerically; anything else after, by text."""
    rule, _, number = tid.partition("-")
    if rule.isdigit() and number.isdigit():
        return (0, int(rule), int(number), "")
    return (1, 0, 0, tid)


def ids_by_bucket(report: dict) -> dict[str, list[str]]:
    failures = report.get("failures") or {}
    return {b: sorted((row["id"] for row in failures.get(b) or []), key=test_key) for b in BUCKETS}


@dataclass
class GateResult:
    regressed: bool = False
    lines: list[str] = field(default_factory=list)


def gate(report: dict, baseline: dict) -> GateResult:
    """Gate one classify.py report (one mode, one paranoia level). Fail-closed."""
    result = GateResult()
    say = result.lines.append
    mode = report.get("mode")
    paranoia = report.get("paranoia")
    level = f"PL{paranoia}"
    if not baseline or not isinstance(baseline, dict) or not baseline.get("modes"):
        result.regressed = True
        say(f"BASELINE MISSING: empty or missing baseline for {mode}/{level} — REGRESSED.")
        return result
    expected = ((baseline.get("modes") or {}).get(mode) or {}).get("results", {}).get(level)
    if expected is None:
        result.regressed = True
        say(f"BASELINE MISSING: no entry for {mode}/{level} — REGRESSED (fail-closed).")
        return result

    # Corpus SHA & sample count lock: a shrunken run or substituted corpus must never pass.
    base_corpus_sha = expected.get("corpus_sha256") or baseline.get("corpus_sha256")
    now_corpus_sha = report.get("corpus_sha256")
    if base_corpus_sha:
        if not now_corpus_sha:
            result.regressed = True
            say(f"CORPUS SHA MISSING: baseline requires {base_corpus_sha} — REGRESSED.")
        elif base_corpus_sha != now_corpus_sha:
            result.regressed = True
            say(f"CORPUS SHA MISMATCH: now={now_corpus_sha} != baseline={base_corpus_sha} — REGRESSED.")

    expected_run = int(expected.get("run", 0))
    actual_run = int(report.get("run", 0))
    if actual_run < expected_run:
        result.regressed = True
        say(f"CORPUS SHRANK: run={actual_run} < baseline={expected_run} (missing {expected_run - actual_run}) — REGRESSED.")

    # Exact test-ID set lock when recorded (catches both missing IDs and same-count ID substitution).
    base_all_ids = expected.get("all_ids")
    now_all_ids = report.get("all_ids")
    if base_all_ids is not None:
        if now_all_ids is None:
            result.regressed = True
            say("MISSING ALL_IDS: baseline locks corpus ID set but report omitted all_ids — REGRESSED.")
        else:
            missing_ids = sorted(set(base_all_ids) - set(now_all_ids), key=test_key)
            extra_ids = sorted(set(now_all_ids) - set(base_all_ids), key=test_key)
            if missing_ids:
                result.regressed = True
                say(f"MISSING TEST IDS: {len(missing_ids)} test(s) missing from run (e.g. {missing_ids[:5]}) — REGRESSED.")
            if extra_ids and len(now_all_ids) == len(base_all_ids):
                result.regressed = True
                say(f"SUBSTITUTED TEST IDS: {len(extra_ids)} unexpected ID(s) replaced baseline corpus (e.g. {extra_ids[:5]}) — REGRESSED.")

    # Hard cap on unjudged & 5xx errors.
    unjudged_now = int(report.get("unjudged", (report.get("buckets") or {}).get("unjudged", 0)))
    unjudged_base = int(expected.get("unjudged", (expected.get("buckets") or {}).get("unjudged", 0)))
    unjudged_cap = int(baseline.get("max_unjudged", unjudged_base))
    if unjudged_now > unjudged_cap:
        result.regressed = True
        say(f"UNJUDGED EXCEEDED: now={unjudged_now} > allowed={unjudged_cap} — REGRESSED.")

    err_5xx = int(report.get("status_5xx", 0))
    if err_5xx > int(baseline.get("max_5xx", 0)):
        result.regressed = True
        say(f"5XX ERRORS: {err_5xx} unexpected 5xx response(s) — REGRESSED.")

    tolerance = {**DEFAULT_BUCKET_TOLERANCE, **(baseline.get("bucket_tolerance") or {})}
    actual = report.get("buckets") or {}
    base_buckets = expected.get("buckets") or {}
    say(f"BASELINE {mode}/{level}, per bucket (no offset between buckets):")
    say(f"  {'bucket':<18} {'now':>6} {'baseline':>9} {'allowed':>8}")
    for bucket in BUCKETS:
        now = int(actual.get(bucket, 0))
        base = int(base_buckets.get(bucket, 0))
        allowed = base + int(tolerance.get(bucket, 0))
        mark = ""
        if now > allowed:
            mark = "  REGRESSED"
            result.regressed = True
        elif now < base:
            mark = "  improved"
        say(f"  {bucket:<18} {now:>6} {base:>9} {allowed:>8}{mark}")
    total_allowed = int(expected["failed"]) + int(baseline.get("tolerance", 0))
    total_mark = ""
    if int(report["failed"]) > total_allowed:
        total_mark = "  REGRESSED"
        result.regressed = True
    say(f"  {'total':<18} {report['failed']:>6} {expected['failed']:>9} {total_allowed:>8}{total_mark}")

    base_ids = expected.get("failed_ids")
    if base_ids:
        now_ids = ids_by_bucket(report)
        where_now = {tid: b for b, ids in now_ids.items() for tid in ids}
        where_base = {tid: b for b, ids in base_ids.items() for tid in ids}
        new_fail = sorted(set(where_now) - set(where_base), key=test_key)
        new_pass = sorted(set(where_base) - set(where_now), key=test_key)
        moved = sorted((t for t in set(where_now) & set(where_base) if where_now[t] != where_base[t]), key=test_key)
        say(f"Per test against the baseline: {len(new_fail)} new failure(s), {len(new_pass)} new pass(es), "
            f"{len(moved)} moved bucket.")
        for tid in new_fail:
            say(f"  + {tid:<16} {where_now[tid]}")
        for tid in new_pass:
            say(f"  - {tid:<16} was {where_base[tid]}")
        for tid in moved:
            say(f"  ~ {tid:<16} {where_base[tid]} -> {where_now[tid]}")
    else:
        say("Per test: the baseline records no test ids for this level; "
            "`baseline_gate.py record` adds them from a report.")

    if result.regressed:
        say("BASELINE REGRESSION — a failure bucket grew past the recorded baseline.")
    elif any(int(actual.get(b, 0)) < int(base_buckets.get(b, 0)) for b in BUCKETS):
        say("Baseline improved. Record it in tests/ftw/baseline.json in the same PR "
            "(baseline_gate.py record).")
    return result


def record(baseline: dict, reports: list[dict]) -> list[str]:
    """Write the counts and failing test ids of `reports` into `baseline`."""
    done = []
    for report in reports:
        mode = report["mode"]
        level = f"PL{report['paranoia']}"
        results = baseline.setdefault("modes", {}).setdefault(mode, {}).setdefault("results", {})
        entry = results.setdefault(level, {})
        entry.update({
            "run": report["run"],
            "passed": report["passed"],
            "failed": report["failed"],
            "pass_rate": report["pass_rate"],
            "buckets": {b: int((report.get("buckets") or {}).get(b, 0)) for b in BUCKETS},
            "failed_ids": ids_by_bucket(report),
        })
        done.append(f"{mode}/{level}")
    return done


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    check = sub.add_parser("check")
    check.add_argument("--baseline", required=True)
    check.add_argument("report")
    rec = sub.add_parser("record")
    rec.add_argument("--baseline", required=True)
    rec.add_argument("reports", nargs="+")
    args = ap.parse_args(argv)

    with open(args.baseline, encoding="utf-8") as fh:
        baseline = json.load(fh)
    if args.cmd == "check":
        with open(args.report, encoding="utf-8") as fh:
            result = gate(json.load(fh), baseline)
        print("\n".join(result.lines))
        return 1 if result.regressed else 0

    reports = []
    for path in args.reports:
        with open(path, encoding="utf-8") as fh:
            reports.append(json.load(fh))
    done = record(baseline, reports)
    with open(args.baseline, "w", encoding="utf-8") as fh:
        json.dump(baseline, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    print(f"recorded {', '.join(done)} into {args.baseline}; update recorded_at / recorded_from "
          "and the _comment, then scripts/capabilities.py render")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
