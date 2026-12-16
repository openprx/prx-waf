# Patched pingora-core 0.9.1

This directory is the crates.io package `pingora-core` 0.9.1 (upstream commit
`f86ffda5d3ae5c3baf5125682138b33b26c01b08`, package checksum
`a535f47f65fdcb003f9e1df04cd18e614c128dfe9388acce3f211ae38ac14d68` in the
pre-patch `Cargo.lock`), used in place of the registry copy through
`[patch.crates-io]` in the workspace `Cargo.toml`.

## What changed, and why

Why: the relay in `vendor/pingora-proxy` must go on reading a connection while
a write to it is blocked (see that README). That takes writes that can be
resumed after their future was dropped, because the write and the read both
borrow the whole session. Pingora has them for HTTP/1 responses
(`send_proxy_task` and `write_proxy_tasks`), and the body writer below has
them for both directions, but two sessions do not offer them, and their
streams and writers are private to this crate:

- the HTTP/1 client session (requests to the origin) has only `write_body`,
  which loses its place when it is dropped;
- the HTTP/2 server session (responses to the client) panics with
  `H2 proxy task API not yet implemented`.

What changed:

- `src/protocols/http/v1/client.rs`: `send_body_task`, `has_pending_body_task`
  and `write_body_task` on the client session, a thin layer over the existing
  `BodyWriter` tasks. `write_body` and `finish_body` are unchanged.
- `src/protocols/http/v2/server.rs`: `send_proxy_task`,
  `has_pending_proxy_tasks` and `write_proxy_tasks` on the server session, with
  the semantics of `response_duplex_vec`.
- `src/protocols/http/server.rs`: the three dispatching methods call them for
  HTTP/2 instead of panicking. `supports_proxy_task_api` still answers `false`
  for HTTP/2, so the paths that ask it behave as before.
- `src/protocols/http/v1/server.rs`:
  - the direct writes of a response header or body are refused while a queued
    one is unfinished, so that an error page cannot land in the middle of it;
  - `write_proxy_tasks` flushes the data it has before it reports a failed
    task, as `response_duplex_vec` does.
- Unit tests for each of these in the same files.
- One comment line after the licence header of each changed file: the notice
  that the file is modified (Apache-2.0 section 4(b)).
- `examples/` is left out, with its three `[[example]]` entries in
  `Cargo.toml`: it holds test keys, which this repository does not carry.
- This README is added. The published package has no README and no `NOTICE`
  file; its `LICENSE` (Apache-2.0) is kept. Nothing else differs from it.

To see the whole difference, compare with the registry copy:

```text
diff -r ~/.cargo/registry/src/index.crates.io-*/pingora-core-0.9.1 vendor/pingora-core
```

Run the tests of the changed modules (the crate is outside the workspace and
resolves its own packaged `Cargo.lock`; other modules' tests need the network
or files that the package does not ship):

```text
cargo test --manifest-path vendor/pingora-core/Cargo.toml --locked --lib protocols::http
```

## Keeping it

- The root `Cargo.toml` and `fuzz/Cargo.toml` patch it, and
  `vendor/pingora-proxy/Cargo.toml` does for that crate's own tests. The
  section "Keeping it" of `vendor/pingora-proxy/README.md` applies to both
  crates: they move together, `scripts/check-vendored-patches.py` fails when
  one stays behind, and the audit job matches advisories against both.
- **Remove it** when an upstream release lets a proxy read a session while a
  write to it is blocked, in both protocols, together with the part of
  `vendor/pingora-proxy` that uses it. Then run
  `crates/gateway/tests/duplex_relay.rs` and
  `crates/gateway/tests/websocket_passthrough.rs`.
- The upstream code is kept as published; the workspace lints, `rustfmt` and
  clippy do not cover it. The production changes add no `unwrap`, `expect`,
  panic or `unsafe`.
