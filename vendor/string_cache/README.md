# Patched string_cache 0.9.0

This directory is the crates.io package `string_cache` 0.9.0 (upstream commit
`eb5ad11b53a8e132fa09781f062c47ce352f80d6`), used in place of the registry
copy through `[patch.crates-io]` in the workspace `Cargo.toml`. The HTML
parser of the Lane 2 XSS DOM detector (html5ever 0.39, through markup5ever and
web_atoms) interns every tag and attribute name with it.

## What changed, and why

- `src/dynamic_set.rs`, about six lines: the bucket index of the
  process-wide table of dynamic atoms is keyed per process (a SipHash under
  `std::collections::hash_map::RandomState` keys, drawn once, with the
  table). The entry stores the keyed hash, so `remove` finds the same bucket
  and `Atom::get_hash` stays consistent within the process; `insert`'s
  `hash` argument is no longer used (B10b design, section 4.1).
- `src/op_count.rs` (new), and one line each in `src/lib.rs`,
  `src/dynamic_set.rs` (`Set::insert`) and `src/atom.rs` (`Clone`): a
  per-thread count of the creations of dynamic atoms, an insert into the
  dynamic set (of a new or an existing entry, so every intern) or a clone of
  a dynamic atom. Drops are not counted; every reference is dropped once, so
  the updates to the entries are twice the creations. The count is kept in
  total and per bucket of 1 024, indexed by bits 12 to 21 of the entry's
  keyed hash, with the busiest bucket tracked; names that share a bucket
  share a count, which only over-counts. `op_count::begin()` zeroes the
  thread's counts and returns a `Session`; `op_count::read(&session)` gives
  `(total, busiest bucket)`, or `None` if it is called on another thread or
  after a later `begin` on the same one, which the caller treats as over its
  limit. Always compiled; `Cell`s in a `const` thread-local without `Drop`,
  saturating adds, no lock and no allocation: a few nanoseconds per
  creation, and 4 KiB per thread.
- Why: creations are counted so that they can be capped. The Lane 2 XSS DOM
  detector reads this count on the parsing thread to cap the creations of
  one call, in total and per name (B10b design, Addendum 1, A1.9).
- This section of the README is added. The upstream README follows it
  unchanged.
- `Cargo.toml`, two changes to the published, normalised manifest: the
  `[[example]]` (`examples/simple.rs`) and `[[test]]`
  (`tests/small-stack.rs`) entries are removed, because those files are not
  copied, and a `[package.metadata.cargo-machete]` section ignores
  `new_debug_unreachable`, which the crate uses under its lib name
  `debug_unreachable` (`src/atom.rs`) and `cargo machete` would otherwise
  report as unused.
- Nothing else differs from the published package. Its `.cargo_vcs_info.json`,
  `.github/`, `.gitignore`, `Cargo.lock`, `Cargo.toml.orig`, `examples/` and
  `tests/` are not copied.

To see the whole difference, compare with the registry copy:

```text
diff -r ~/.cargo/registry/src/index.crates.io-*/string_cache-0.9.0 vendor/string_cache
```

## Keeping it

- **Two workspaces patch it.** The root `Cargo.toml` and `fuzz/Cargo.toml`,
  which is its own workspace, each carry the same `[patch.crates-io]` entry;
  without it the fuzz targets resolve the registry copy, which has no
  `op_count`, and waf-engine does not build there. Keep the two entries the
  same.
- **Any bump re-applies the change.** A new scraper, html5ever, markup5ever or
  web_atoms that moves to another string_cache leaves this patch unused, and
  cargo only warns about an unused patch. Re-apply the change to that
  string_cache here, re-run the waf-engine unit test
  `the_name_table_is_keyed_per_process`, the count's tests
  (`the_name_count_is_per_thread_and_per_meter`,
  `headroom_covers_every_token`) and the ignored timing test
  `xss_detector_concurrent_shared_names`
  (`crates/waf-engine/tests/lane2_html_cost_timing.rs`, release build), and
  have the diff reviewed.
- **Drop it once upstream keys the index and counts.** The detector's caps
  read `op_count`, so they go first: removing the module needs the caps
  removed or moved to another count. When a string_cache release takes the
  bucket from a per-process random key itself and the count is no longer
  needed, remove this directory, both `[patch.crates-io]` entries and the
  workspace `exclude`, and keep the unit test, which then checks the upstream
  behaviour.
- The upstream code is kept as published; the workspace lints, `rustfmt` and
  clippy do not cover it. The changed and added lines add no `unwrap`,
  `expect` or panic, and one `unsafe` dereference: the count's call in
  `Clone` (`src/atom.rs`) reads the entry's `hash` through the same pointer
  the upstream line after it dereferences, with a `// SAFETY:` comment.

## Upstream README

# string-cache

[![Build Status](https://github.com/servo/string-cache/actions/workflows/ci.yml/badge.svg)](https://github.com/servo/string-cache/actions)

[Documentation](https://docs.rs/string_cache/)

A string interning library for Rust, developed as part of the [Servo](https://github.com/servo/servo) project.

## Simple usage

In `Cargo.toml`:

```toml
[dependencies]
string_cache = "0.9"
```

In `lib.rs`:

```rust
extern crate string_cache;
use string_cache::DefaultAtom as Atom;
```

## With static atoms

In `Cargo.toml`:

```toml
[package]
build = "build.rs"

[dependencies]
string_cache = "0.9"

[build-dependencies]
string_cache_codegen = "0.6"
```

In `build.rs`:

```rust
extern crate string_cache_codegen;

use std::env;
use std::path::Path;

fn main() {
    string_cache_codegen::AtomType::new("foo::FooAtom", "foo_atom!")
        .atoms(&["foo", "bar"])
        .write_to_file(&Path::new(&env::var("OUT_DIR").unwrap()).join("foo_atom.rs"))
        .unwrap()
}
```

In `lib.rs`:

```rust
extern crate string_cache;

mod foo {
    include!(concat!(env!("OUT_DIR"), "/foo_atom.rs"));
}
```

The generated code will define a `FooAtom` type and a `foo_atom!` macro.
The macro can be used in expression or patterns, with strings listed in `build.rs`.
For example:

```rust
fn compute_something(input: &foo::FooAtom) -> u32 {
    match *input {
        foo_atom!("foo") => 1,
        foo_atom!("bar") => 2,
        _ => 3,
    }
}
```
