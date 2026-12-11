# Patched pingora-proxy 0.9.1

This directory is the crates.io package `pingora-proxy` 0.9.1 (upstream commit
`f86ffda5d3ae5c3baf5125682138b33b26c01b08`, package checksum
`8e3d5670490740405ecc8c6f75c3fcbce4d24f7adaffb355ca44550e7918e358` in the
pre-patch `Cargo.lock`), used in place of the registry copy through
`[patch.crates-io]` in the workspace `Cargo.toml`. Every HTTP/1.1 and HTTP/2
listener of the gateway proxies through it.

## What changed, and why

Why: for an upgrade request without a body (every WebSocket handshake), the
downstream half of `proxy_1to1` queues the end of the request body
(`HttpTask::Body(None, true)`) for the upstream half before the duplex loop
starts. `proxy_handle_upstream` then takes either that end or the origin's
response first, through an unbiased `select!`. When the origin's `101` was
already readable and was taken first, the queued end was handled after the
switch, and `request_done && client_session.was_upgraded()` read it as the end
of the upgraded stream: the loop returned and both connections closed right
after the client had received the `101`. The order is lost when the origin
answers the upgrade faster than the proxy thread gets from writing the request
to its first poll of the upstream half, which happens when that thread is held
off the CPU in between. `crates/gateway/tests/websocket_passthrough.rs`
(`a_five_byte_text_frame_is_echoed_without_waiting_for_a_window`) saw it as an
EOF right after the `101`.

The fix is upstream's. It landed on upstream `main` on 2026-12-07 in
`8f6abe2f641f1477cfc145ccb6395d19b1017336` (replicated from
cloudflare/pingora#1051, which GitHub still shows as open, because Cloudflare
merges by internal replication) and
`69b58ed4bd5dfb979df4abe655ac959ffeb5b404`. No pingora-proxy release carried
it when this copy was made.

- `src/proxy_h1.rs`, `proxy_handle_upstream`, the `rx.recv()` branch: the
  production change of those commits, unchanged. A plain `Body` end handled
  after the switch keeps the request direction open
  (`request_done = false`), as when it is handled before the `101`. Only an
  `UpgradedBody` end, a dropped sender or an unexpected task ends the request
  direction of an upgraded connection. The end of the pre-upgrade body is
  still finished on the upstream connection, as before.
- `src/proxy_h1.rs`, `mod tests`: the four unit tests those commits add
  (`upgraded_stream_survives_request_end_handled_after_101` with its helper
  `read_until_head_end`, and
  `upgrade_tunnel_stays_open_when_request_body_{ends_after,ends_before,is_sent_after}_101`
  with `assert_upgrade_tunnel_relays_data`). Two adaptations to 0.9.1:
  - they build the proxy on `ResponseFilter101`, which 0.9.1's test module
    has, instead of upstream's later `AbandonmentSignalProxy`, which it does
    not; `proxy_handle_upstream` calls no `ProxyHttp` hook, so the choice
    does not matter to them;
  - `assert_upgrade_tunnel_relays_data` imports `tokio::io::AsyncReadExt`
    itself, as upstream's module does at its top.

  With the production change reverted, the three cases that handle the end
  after the `101` fail and the control (`ends_before_101`) passes.
- `src/proxy_h1.rs`, one comment line after the licence header: the notice
  that the file is modified (Apache-2.0 section 4(b)).
- This README is added. The published package has no README and no `NOTICE`
  file (nor does the upstream repository at that commit); its `LICENSE`
  (Apache-2.0) is kept.
- Nothing else differs from the published package. Every file it ships is
  kept, `.cargo_vcs_info.json`, `Cargo.lock` and `Cargo.toml.orig` included.

To see the whole difference, compare with the registry copy:

```text
diff -r ~/.cargo/registry/src/index.crates.io-*/pingora-proxy-0.9.1 vendor/pingora-proxy
```

Run the crate's own tests (it is outside the workspace and resolves its own
packaged `Cargo.lock`, which `--locked` keeps unchanged):

```text
cargo test --manifest-path vendor/pingora-proxy/Cargo.toml --locked
```

## Why vendoring this crate is acceptable here

`deny.toml` records that vendoring a Cloudflare crate (pingora-rustls) to carry
a one-line manifest change was rejected on 2026-07-29: that change only
cleared an unmaintained-crate advisory, with no defect behind it. This copy
fixes a defect that closes real WebSocket connections, with a change of about
ten lines that upstream has already merged, and it adds no new source:
`[sources]` is unchanged, and the crate's license is the one the registry copy
already had.

It does take pingora-proxy out of what the advisory gates see: `Cargo.lock`
lists a patched path crate without a `source`, and cargo-deny and cargo-audit
match advisories only against registry crates. The `audit` job of
`.github/workflows/sec-audit.yml` therefore also audits a copy of `Cargo.lock`
in which every `vendor/` crate carries its crates.io source again
(`scripts/vendored-as-registry-lock.py`), so an advisory against
pingora-proxy 0.9.1 still fails the audit.

## Keeping it

- **Two workspaces patch it.** The root `Cargo.toml` and `fuzz/Cargo.toml`,
  which is its own workspace, each carry the same `[patch.crates-io]` entry.
  Keep the two entries the same.
- **A pingora update does not fail the build by itself.** While the
  requirement is `0.9`, cargo picks this patch over every later 0.9.x release
  without a warning, so `cargo update` would move the other pingora crates and
  leave pingora-proxy at 0.9.1, a security release included. Past `0.9`, cargo
  only warns that the patch `was not used in the crate graph` and records it as
  `[[patch.unused]]` in the lock file. `scripts/check-vendored-patches.py`, run
  by the `lint` job of `.github/workflows/ci.yml`, fails both: when the locked
  pingora-proxy is not the locked pingora-core version, and when the root or
  the fuzz lock file lists an unused patch. Before moving pingora, check
  whether the new pingora-proxy carries the commits above; if it does not,
  re-apply the change to it here.
- **Remove it** together with both `[patch.crates-io]` entries and the
  workspace `exclude` entry with the first pingora-proxy release that carries
  the fix, then run `crates/gateway/tests/websocket_passthrough.rs`. The two
  scripts above and their CI steps stay: they cover every crate under
  `vendor/`.
- The upstream code is kept as published; the workspace lints, `rustfmt` and
  clippy do not cover it. The production change adds no `unwrap`, `expect`,
  panic or `unsafe`.
