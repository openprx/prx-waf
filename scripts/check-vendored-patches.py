#!/usr/bin/env python3
# Fail when a crate vendored under vendor/ has silently stopped replacing its
# registry release, or silently stayed behind a pingora update. Cargo fails on
# neither:
#
# - A [patch.crates-io] entry whose version no longer matches the requirement
#   is only warned about ("was not used in the crate graph") and recorded in
#   the lock file as `[[patch.unused]]`. Checked in every lock file given.
# - While the requirement is `0.9`, the vendored pingora-proxy 0.9.1 wins over
#   every later 0.9.x release without a warning, so `cargo update` moves the
#   other pingora crates and leaves pingora-proxy behind. Pingora releases its
#   crates in lockstep, so the locked pingora-proxy must be the locked
#   pingora-core version. Checked in the main lock file only: a lock file
#   resolved afresh (the fuzz workspace has no committed one) would fail as soon
#   as upstream publishes, while the committed one fails on the update itself.
#
# Usage: check-vendored-patches.py <Cargo.lock> [--unused-only <Cargo.lock>]...
import argparse
import sys
import tomllib


def load(path):
    with open(path, "rb") as handle:
        return tomllib.load(handle)


def unused_patches(path, lock):
    return [
        f"{path}: [[patch.unused]] {entry.get('name')} {entry.get('version')}: "
        "a vendored crate no longer replaces its registry release"
        for entry in lock.get("patch", {}).get("unused", [])
    ]


def pingora_mismatch(path, lock):
    versions = {}
    for package in lock.get("package", []):
        versions.setdefault(package["name"], set()).add(package["version"])
    proxy = sorted(versions.get("pingora-proxy", ()))
    core = sorted(versions.get("pingora-core", ()))
    if proxy != core:
        return [
            f"{path}: pingora-proxy {proxy} is not the pingora-core version {core}: "
            "vendor/pingora-proxy stayed behind a pingora update"
        ]
    return []


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("lock")
    parser.add_argument("--unused-only", action="append", default=[])
    args = parser.parse_args()

    failures = []
    lock = load(args.lock)
    failures += unused_patches(args.lock, lock)
    failures += pingora_mismatch(args.lock, lock)
    for path in args.unused_only:
        failures += unused_patches(path, load(path))

    for failure in failures:
        print(f"error: {failure}", file=sys.stderr)
    if failures:
        return 1
    checked = ", ".join([args.lock, *args.unused_only])
    print(f"vendored patches in use: {checked}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
