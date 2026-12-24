#!/usr/bin/env python3
"""Q02: DB #[ignore] test discovery, isolated per-test Postgres runner, and zero-skip gate.

Discovers every `#[ignore]` integration test across the workspace, verifies
that no expected DB test target is missing, runs each target against an
isolated PostgreSQL database with `--include-ignored --test-threads=1`, and fails
closed if any expected test is missing, filtered out, or skipped.

Standard library only.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REQUIRED_WAF_API_DB_TARGETS = [
    "custom_rule_editor",
    "custom_rules_apply",
    "db_access_control",
    "db_api_security",
    "db_audit_export",
    "db_backend_pools",
    "db_certificate_activation",
    "db_challenge",
    "db_cluster_policy_rollback",
    "db_policy_history",
    "db_rate_limits",
    "db_semantic_policy",
    "db_storage_ops",
    "db_tuning",
    "host_defense_config",
    "readiness",
    "totp_flow",
]


def discover_ignored_tests(repo_root: Path) -> list[dict]:
    """Scan Rust test sources under crates/ for #[ignore] test functions."""
    found: list[dict] = []
    ignore_re = re.compile(r"#\[\s*ignore(?:\s*=\s*\"[^\"]*\")?\s*\]")
    fn_re = re.compile(r"(?:pub\s+)?(?:async\s+)?fn\s+([a-zA-Z0-9_]+)\s*\(")

    for rs in sorted((repo_root / "crates").rglob("*.rs")):
        rel = rs.relative_to(repo_root).as_posix()
        parts = rel.split("/")
        if len(parts) < 3:
            continue
        crate = parts[1]
        is_integration = len(parts) >= 4 and parts[2] == "tests"
        target = rs.stem if is_integration else crate
        lines = rs.read_text(encoding="utf-8", errors="replace").splitlines()
        pending_ignore = False
        window = 0
        for idx, line in enumerate(lines, start=1):
            if ignore_re.search(line):
                pending_ignore = True
                window = 0
                continue
            if pending_ignore:
                window += 1
                m = fn_re.search(line)
                if m:
                    found.append({
                        "crate": crate,
                        "target": target,
                        "kind": "integration" if is_integration else "unit",
                        "test_name": m.group(1),
                        "file": rel,
                        "line": idx,
                    })
                    pending_ignore = False
                elif window > 6:
                    pending_ignore = False
    return found


def validate_manifest(discovered: list[dict], required_targets: list[str] | None = None) -> tuple[bool, list[str]]:
    """Fail closed if any required DB target is missing from discovery."""
    required = required_targets if required_targets is not None else REQUIRED_WAF_API_DB_TARGETS
    present = {row["target"] for row in discovered if row["crate"] == "waf-api"}
    missing = sorted(set(required) - present)
    errors = [f"missing required waf-api DB test target: {t}" for t in missing]
    return (len(errors) == 0, errors)


def discover_total_integration_tests(repo_root: Path) -> dict[str, int]:
    """Count all #[test] / #[tokio::test] functions in each crates/waf-api/tests/*.rs file."""
    totals: dict[str, int] = {}
    tests_dir = repo_root / "crates" / "waf-api" / "tests"
    if not tests_dir.is_dir():
        return totals
    test_attr_re = re.compile(r"(?m)^\s*#\[(?:tokio::)?test\b")
    for rs in sorted(tests_dir.glob("*.rs")):
        totals[rs.stem] = len(test_attr_re.findall(rs.read_text(encoding="utf-8", errors="replace")))
    return totals


def parse_cargo_test_summary(stdout: str) -> dict:
    """Parse Rust `test result:` summary lines and per-test `test <name> ... ok` lines."""
    passed = 0
    failed = 0
    ignored = 0
    filtered = 0
    saw_summary = False
    passed_names: list[str] = []
    name_re = re.compile(r"^test\s+([a-zA-Z0-9_:]+)\s+\.\.\.\s+ok\s*$")
    for line in stdout.splitlines():
        nm = name_re.match(line.strip())
        if nm:
            passed_names.append(nm.group(1))
        m = re.search(
            r"test result:\s+\w+\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;\s+\d+\s+measured;\s+(\d+)\s+filtered out",
            line,
        )
        if m:
            saw_summary = True
            passed += int(m.group(1))
            failed += int(m.group(2))
            ignored += int(m.group(3))
            filtered += int(m.group(4))
    return {
        "saw_summary": saw_summary,
        "passed": passed,
        "failed": failed,
        "ignored": ignored,
        "filtered": filtered,
        "passed_names": passed_names,
    }


def judge_suite_results(
    expected_targets: list[str],
    runs: list[dict],
    expected_counts: dict[str, int] | None = None,
    expected_ignored_names: dict[str, list[str]] | None = None,
) -> dict:
    """Evaluate executed DB test records; fail closed on missing, skipped, filtered, or partial targets."""
    by_target = {r["target"]: r for r in runs}
    failures: list[str] = []
    for target in expected_targets:
        rec = by_target.get(target)
        if rec is None:
            failures.append(f"target '{target}' was not executed")
            continue
        if rec.get("exit_code") != 0:
            failures.append(f"target '{target}' exited with code {rec.get('exit_code')}")
            continue
        if rec.get("saw_summary") is False:
            failures.append(f"target '{target}' emitted no cargo test summary")
            continue
        passed = int(rec.get("passed", 0))
        failed = int(rec.get("failed", 0))
        ignored = int(rec.get("ignored", 0))
        filtered = int(rec.get("filtered", 0))
        if failed > 0:
            failures.append(f"target '{target}' had {failed} failed test(s)")
        if passed <= 0:
            failures.append(f"target '{target}' ran 0 tests (silent skip)")
        if ignored > 0:
            failures.append(f"target '{target}' left {ignored} test(s) ignored (partial run)")
        if filtered > 0:
            failures.append(f"target '{target}' filtered out {filtered} test(s) (partial run)")
        expected = (expected_counts or {}).get(target)
        if expected is None and rec.get("expected_cases") is not None:
            expected = int(rec["expected_cases"])
        if expected is not None and passed < int(expected):
            failures.append(
                f"target '{target}' passed {passed} < expected {expected} test(s) (incomplete/unreported run)"
            )
        req_names = (expected_ignored_names or {}).get(target) or rec.get("expected_ignored_names") or []
        reported_names = rec.get("passed_names") or []
        if req_names and reported_names:
            reported_set = set(reported_names)
            missing_names = [n for n in req_names if n not in reported_set]
            if missing_names:
                failures.append(
                    f"target '{target}' omitted required DB test(s): {', '.join(missing_names)}"
                )
    return {
        "status": "PASS" if not failures else "FAILED",
        "expected_count": len(expected_targets),
        "executed_count": len(runs),
        "failures": failures,
    }


def git_sha(repo_root: Path) -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repo_root, text=True
        ).strip()
    except Exception:
        return "unknown"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Discover and execute isolated PostgreSQL DB tests")
    ap.add_argument("--repo", default=".", help="Path to prx-waf repository root")
    ap.add_argument("--discover-only", action="store_true", help="Only discover and validate manifest")
    ap.add_argument("--database-url", default=os.environ.get("DATABASE_URL", ""), help="PostgreSQL connection URL")
    ap.add_argument("--report", default="", help="Write JSON execution report to path")
    ap.add_argument("--targets", nargs="*", help="Optional subset of waf-api integration targets to execute")
    args = ap.parse_args(argv)

    repo_root = Path(args.repo).resolve()
    discovered = discover_ignored_tests(repo_root)
    ok, errors = validate_manifest(discovered)
    if not ok:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    if args.discover_only:
        payload = {
            "sha": git_sha(repo_root),
            "discovered_total": len(discovered),
            "required_waf_api_targets": REQUIRED_WAF_API_DB_TARGETS,
            "tests": discovered,
        }
        out = json.dumps(payload, indent=2)
        if args.report:
            Path(args.report).write_text(out + "\n", encoding="utf-8")
        else:
            print(out)
        return 0

    if not args.database_url:
        print("ERROR: --database-url or DATABASE_URL is required to execute DB tests", file=sys.stderr)
        return 2

    discovered_counts: dict[str, int] = {}
    discovered_names: dict[str, list[str]] = {}
    for row in discovered:
        if row["crate"] == "waf-api" and row["kind"] == "integration":
            t = row["target"]
            discovered_counts[t] = discovered_counts.get(t, 0) + 1
            discovered_names.setdefault(t, []).append(row["test_name"])

    total_in_file = discover_total_integration_tests(repo_root)
    if args.targets:
        targets = list(args.targets)
    else:
        targets = sorted(set(REQUIRED_WAF_API_DB_TARGETS) | set(discovered_counts.keys()))
    expected_total_counts = {
        t: max(total_in_file.get(t, 0), discovered_counts.get(t, 0))
        for t in targets
    }
    sha = git_sha(repo_root)
    runs: list[dict] = []
    env = dict(os.environ)
    env["DATABASE_URL"] = args.database_url

    for target in targets:
        started = datetime.datetime.now(datetime.timezone.utc).isoformat()
        cmd = ["cargo", "test", "-p", "waf-api", "--test", target, "--", "--include-ignored", "--test-threads=1"]
        proc = subprocess.run(cmd, cwd=repo_root, env=env, capture_output=True, text=True)
        ended = datetime.datetime.now(datetime.timezone.utc).isoformat()
        summary = parse_cargo_test_summary(proc.stdout + "\n" + proc.stderr)
        runs.append({
            "sha": sha,
            "crate": "waf-api",
            "target": target,
            "expected_cases": expected_total_counts.get(target, 0),
            "expected_ignored_cases": discovered_counts.get(target, 0),
            "expected_ignored_names": discovered_names.get(target, []),
            "started_utc": started,
            "ended_utc": ended,
            "exit_code": proc.returncode,
            **summary,
        })

    verdict = judge_suite_results(
        targets,
        runs,
        expected_counts=expected_total_counts,
        expected_ignored_names=discovered_names,
    )
    report = {"sha": sha, "verdict": verdict, "runs": runs}
    rendered = json.dumps(report, indent=2)
    if args.report:
        Path(args.report).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0 if verdict["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
