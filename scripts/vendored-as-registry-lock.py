#!/usr/bin/env python3
# Write a copy of Cargo.lock in which every crate vendored under vendor/ and
# used through [patch.crates-io] carries its crates.io source again, so that
# cargo-audit matches advisories against the release it was cut from. A path
# crate has no `source` in Cargo.lock, and cargo-audit and cargo-deny match
# advisories only against registry crates.
#
# Usage: vendored-as-registry-lock.py <repository root> <output lock file>
import pathlib
import sys
import tomllib

REGISTRY = 'source = "registry+https://github.com/rust-lang/crates.io-index"'
root, out_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
names = {
    tomllib.loads(m.read_text(encoding="utf-8"))["package"]["name"]
    for m in (root / "vendor").glob("*/Cargo.toml")
}
found, out, block = set(), [], []


def flush():
    name = next((l[8:-1] for l in block if l.startswith('name = "')), None)
    if name in names and not any(l.startswith("source = ") for l in block):
        at = next(i for i, l in enumerate(block) if l.startswith("version = ")) + 1
        block.insert(at, REGISTRY)
        found.add(name)
    out.extend(block)
    block.clear()


for line in (root / "Cargo.lock").read_text(encoding="utf-8").splitlines():
    if line == "[[package]]":
        flush()
    block.append(line)
flush()
if found != names:
    sys.exit(f"vendored crates missing from Cargo.lock as path crates: {sorted(names - found)}")
out_path.write_text("\n".join(out) + "\n", encoding="utf-8")
print(f"restored the crates.io source on: {', '.join(sorted(found))}")
