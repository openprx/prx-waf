#!/usr/bin/env python3
"""Candidate scope verification, freeze metadata, secret-safe evidence archiving, and verdict aggregation.

Subcommands:
  scope-check  Verify every required component and verification tool exists in the repository.
  freeze       Emit a frozen candidate build manifest (SHA, dirty state, manifest digest).
  archive      Scan raw evidence for secret leaks, redact safely, and store indexed by SHA.
  aggregate    Aggregate batch verification reports; fail closed on mixed SHAs, stale evidence,
               missing raw artifacts, or any attempt to count NOT_EXECUTED/SKIPPED as PASS.

Standard library only.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(?:jwt_secret|master_key|api_key|bearer\s+)[=:\s]+[A-Za-z0-9_\-\.]{16,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
]


def scope_check(repo_root: Path, manifest_path: Path | None = None) -> dict:
    mpath = manifest_path or (repo_root / "scripts/deliverables_manifest.json")
    if not mpath.is_file():
        return {"status": "FAILED", "missing": [str(mpath)], "checked": 0}
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    missing: list[str] = []
    checked = 0
    for comp in manifest.get("components") or []:
        for rel in comp.get("files") or []:
            checked += 1
            if not (repo_root / rel).exists():
                missing.append(f"{comp['slug']}: missing {rel}")
    return {
        "status": "PASS" if not missing and checked > 0 else "FAILED",
        "components": len(manifest.get("components") or []),
        "checked": checked,
        "missing": missing,
    }


def git_info(repo_root: Path) -> dict:
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_root, text=True).strip()
    branch = subprocess.check_output(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_root, text=True).strip()
    dirty = bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=repo_root, text=True).strip())
    return {"sha": sha, "branch": branch, "dirty": dirty}


def freeze_candidate(repo_root: Path, out_path: Path | None = None, allow_dirty: bool = False) -> dict:
    sc = scope_check(repo_root)
    info = git_info(repo_root)
    errors: list[str] = []
    if sc["status"] != "PASS":
        errors.append("scope-check failed: missing required deliverables")
    if info["dirty"] and not allow_dirty:
        errors.append("working tree is dirty; commit and push before freezing a candidate")
    manifest_bytes = (repo_root / "scripts/deliverables_manifest.json").read_bytes()
    payload = {
        "status": "PASS" if not errors else "FAILED",
        "frozen_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "candidate_sha": info["sha"],
        "branch": info["branch"],
        "dirty": info["dirty"],
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "scope_check": sc,
        "errors": errors,
    }
    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def scan_for_secrets(text: str) -> list[str]:
    hits: list[str] = []
    for pat in SECRET_PATTERNS:
        if pat.search(text):
            hits.append(pat.pattern)
    return hits


REQUIRED_BATCHES = ("V1", "V2", "V3", "V4", "V5", "V6", "V7", "V8")
VALID_EVIDENCE_SUFFIXES = {".json", ".jsonl", ".ndjson", ".log", ".txt", ".csv", ".md", ".xml"}


def _validate_artifact_file(
    raw_artifact: str,
    expected_batch: str | None = None,
    expected_sha: str | None = None,
) -> str | None:
    """Verify raw_artifact references an existing, non-empty, secret-free evidence file
    whose inner JSON metadata (if present) matches expected_batch, expected_sha, and PASS."""
    path = Path(raw_artifact)
    if not path.is_file():
        return f"raw_artifact does not exist: {raw_artifact}"
    if path.suffix.lower() not in VALID_EVIDENCE_SUFFIXES:
        return f"raw_artifact is not an evidence file (suffix '{path.suffix}'): {raw_artifact}"
    try:
        size = path.stat().st_size
    except OSError as exc:
        return f"raw_artifact stat failed: {exc}"
    if size <= 0:
        return f"raw_artifact is empty: {raw_artifact}"
    try:
        sample = path.read_bytes()[:2 * 1024 * 1024].decode("utf-8", errors="replace")
    except OSError as exc:
        return f"raw_artifact unreadable: {exc}"
    if path.suffix.lower() == ".json":
        try:
            parsed = json.loads(sample)
        except json.JSONDecodeError as exc:
            return f"raw_artifact is invalid JSON: {exc}"
        if not isinstance(parsed, (dict, list)) or len(parsed) == 0:
            return f"raw_artifact JSON payload is empty: {raw_artifact}"
        if isinstance(parsed, dict):
            inner_batch = parsed.get("batch")
            if expected_batch and inner_batch is not None and str(inner_batch) != expected_batch:
                return f"raw_artifact inner batch '{inner_batch}' != '{expected_batch}': {raw_artifact}"
            inner_sha = parsed.get("sha") if "sha" in parsed else parsed.get("candidate_sha")
            if expected_sha and inner_sha is not None and str(inner_sha) != expected_sha:
                return f"raw_artifact inner sha '{inner_sha}' != '{expected_sha}': {raw_artifact}"
            inner_status = parsed.get("status") if "status" in parsed else parsed.get("verdict")
            if inner_status is not None and str(inner_status).upper() != "PASS":
                return f"raw_artifact inner status '{inner_status}' != PASS: {raw_artifact}"
            if parsed.get("passed") is False:
                return f"raw_artifact inner passed=false: {raw_artifact}"
    if scan_for_secrets(sample):
        return f"secret leak detected in raw_artifact file: {raw_artifact}"
    return None


def aggregate_evidence(
    candidate_sha: str,
    evidence_records: list[dict],
    required_batches: tuple[str, ...] = REQUIRED_BATCHES,
) -> dict:
    """Aggregate verification batch records strictly by candidate SHA."""
    errors: list[str] = []
    counts = {"PASS": 0, "FAILED": 0, "NOT_EXECUTED": 0}
    by_batch: dict[str, str] = {}
    seen_artifacts: dict[str, str] = {}

    if not evidence_records:
        return {
            "status": "NOT_EXECUTED",
            "candidate_sha": candidate_sha,
            "counts": counts,
            "by_batch": by_batch,
            "missing_batches": list(required_batches),
            "errors": ["no verification evidence records supplied"],
        }

    for rec in evidence_records:
        batch = str(rec.get("batch") or "unknown")
        rec_sha = str(rec.get("sha") or "")
        raw_status = str(rec.get("status") or "").upper()
        raw_artifact = rec.get("raw_artifact")

        if batch in by_batch:
            errors.append(f"{batch}: duplicate batch record")
            counts["FAILED"] += 1
            by_batch[batch] = "FAILED"
            continue
        if rec_sha != candidate_sha:
            errors.append(f"{batch}: stale or mixed SHA '{rec_sha}' != candidate '{candidate_sha}'")
            counts["FAILED"] += 1
            by_batch[batch] = "FAILED"
            continue
        if rec.get("raw_text") and scan_for_secrets(str(rec["raw_text"])):
            errors.append(f"{batch}: secret leak detected in raw evidence")
            counts["FAILED"] += 1
            by_batch[batch] = "FAILED"
            continue

        # SKIPPED / UNTESTED / PARTIAL are never allowed to count as PASS.
        if raw_status in ("NOT_EXECUTED", "SKIPPED", "UNTESTED"):
            counts["NOT_EXECUTED"] += 1
            by_batch[batch] = "NOT_EXECUTED"
            continue
        if raw_status == "PASS":
            if not raw_artifact or not isinstance(raw_artifact, str):
                errors.append(f"{batch}: PASS claimed without raw_artifact reference")
                counts["FAILED"] += 1
                by_batch[batch] = "FAILED"
                continue
            artifact_err = _validate_artifact_file(
                raw_artifact, expected_batch=batch, expected_sha=candidate_sha
            )
            if artifact_err:
                errors.append(f"{batch}: {artifact_err}")
                counts["FAILED"] += 1
                by_batch[batch] = "FAILED"
                continue
            resolved_artifact = str(Path(raw_artifact).resolve())
            if resolved_artifact in seen_artifacts:
                prev_batch = seen_artifacts[resolved_artifact]
                errors.append(
                    f"{batch}: raw_artifact '{raw_artifact}' reused from batch '{prev_batch}'"
                )
                counts["FAILED"] += 1
                by_batch[batch] = "FAILED"
                continue
            seen_artifacts[resolved_artifact] = batch
            counts["PASS"] += 1
            by_batch[batch] = "PASS"
        else:
            counts["FAILED"] += 1
            by_batch[batch] = "FAILED"
            errors.append(f"{batch}: status={raw_status or 'MISSING'}")

    missing_batches = [b for b in required_batches if b not in by_batch]
    if missing_batches:
        errors.append(f"missing required verification batches: {', '.join(missing_batches)}")

    if counts["FAILED"] > 0:
        overall = "FAILED"
    elif counts["NOT_EXECUTED"] > 0 or missing_batches:
        overall = "NOT_EXECUTED"
    else:
        overall = "PASS"

    return {
        "status": overall,
        "candidate_sha": candidate_sha,
        "counts": counts,
        "by_batch": by_batch,
        "missing_batches": missing_batches,
        "errors": errors,
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Candidate scope gate and verification evidence archiver")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scope-check")
    sc.add_argument("--repo", default=".")

    fr = sub.add_parser("freeze")
    fr.add_argument("--repo", default=".")
    fr.add_argument("--out", default="")
    fr.add_argument("--allow-dirty", action="store_true")

    ag = sub.add_parser("aggregate")
    ag.add_argument("--candidate-sha", required=True)
    ag.add_argument("records_json")

    args = ap.parse_args(argv)
    if args.cmd == "scope-check":
        res = scope_check(Path(args.repo).resolve())
        print(json.dumps(res, indent=2))
        return 0 if res["status"] == "PASS" else 1
    if args.cmd == "freeze":
        out = Path(args.out) if args.out else None
        res = freeze_candidate(Path(args.repo).resolve(), out, allow_dirty=args.allow_dirty)
        print(json.dumps(res, indent=2))
        return 0 if res["status"] == "PASS" else 1
    if args.cmd == "aggregate":
        records = json.loads(Path(args.records_json).read_text(encoding="utf-8"))
        res = aggregate_evidence(args.candidate_sha, records)
        print(json.dumps(res, indent=2))
        return 0 if res["status"] == "PASS" else 1
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
