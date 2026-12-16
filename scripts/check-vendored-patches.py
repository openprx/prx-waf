#!/usr/bin/env python3
# Fail when a crate vendored under vendor/ has silently stopped replacing its
# registry release, or silently stayed behind a pingora update. Cargo fails on
# neither:
#
# - A [patch.crates-io] entry whose version no longer matches the requirement
#   is only warned about ("was not used in the crate graph") and recorded in
#   the lock file as `[[patch.unused]]`. Checked in every lock file given.
# - While the requirement is `0.9`, the vendored pingora-core and pingora-proxy
#   0.9.1 win over every later 0.9.x release without a warning, so `cargo update`
#   moves the other pingora crates and leaves these two behind. Pingora releases
#   its crates in lockstep, so every locked pingora crate, vendored or not, must
#   have the same version. Checked in the main lock file only: a lock file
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
    vendored, registry = set(), set()
    for package in lock.get("package", []):
        if package["name"].startswith("pingora"):
            versions = registry if "source" in package else vendored
            versions.add((package["version"], package["name"]))
    if len({version for version, _ in vendored | registry}) > 1:
        listed = [
            ", ".join(f"{name} {version}" for version, name in sorted(versions))
            for versions in (vendored, registry)
        ]
        return [
            f"{path}: the pingora crates are not one version: vendored {listed[0]}; "
            f"from the registry {listed[1]}: a crate under vendor/ stayed behind a pingora update"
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
