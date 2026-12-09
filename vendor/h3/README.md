# Patched h3 0.0.8

This directory is the crates.io package `h3` 0.0.8 (upstream commit
`22c1aa3f44d1463cd7644c8f654fffc9a6da305c`, package checksum `10872b55…` in
the pre-patch `Cargo.lock`), used in place of the registry copy through
`[patch.crates-io]` in the workspace `Cargo.toml`. The HTTP/3 listener
(`crates/gateway/src/http3.rs`) runs on it, through h3-quinn 0.0.10, which
depends on the same h3 0.0.8, so the graph holds one h3.

## What changed, and why

Why: h3 0.0.8 applies its `max_field_section_size` only to a field section
it has decoded. A frame it must hold whole to parse it (a request's HEADERS,
trailing HEADERS, and the frames of the control stream) was received in full
before any size check, and so was a frame of unknown type, which was skipped
only once complete. A frame stream also read another chunk from QUIC for
every frame it returned, so frames already received could sit behind newer
data. The changes bound what h3 holds by the same setting. The only other
change to what it accepts is that a DATA frame cut short by the end of its
stream is now always an error, as RFC 9114 section 7.1 requires.

- `src/proto/frame.rs`: `Frame::decode` takes a payload ceiling and
  classifies a frame from its type and length, before it waits for any
  payload:
  - DATA: unchanged, streamed to the caller.
  - HEADERS, SETTINGS, CANCEL_PUSH, PUSH_PROMISE, GOAWAY and MAX_PUSH_ID,
    which are held whole: refused with `FrameError::TooLarge` when the
    declared length is over the ceiling. The comparison is on `u64`, before
    any conversion to `usize`.
  - The HTTP/2 types 0x2, 0x6, 0x8 and 0x9: refused as before
    (`UnsupportedFrame`, H3_FRAME_UNEXPECTED), now from the header.
  - Every other type: `FrameError::SkipUnknown`, with only the header
    consumed. It replaces `UnknownFrame`.
  - `FrameType::value()` is added.
- `src/frame.rs`:
  - `FrameDecoder` discards the payload of an unknown frame as it arrives,
    so none of it is held, and then decodes the next frame.
  - A held frame over the ceiling is `FrameStreamError::PayloadTooLarge`.
    What is buffered of it is released, and the rest is discarded if the
    stream is read again; it is never parsed.
  - The end of the stream inside a discarded payload is `UnexpectedEnd`
    (H3_FRAME_ERROR), as for any truncated frame.
  - `FrameStream::new_with_max_buffered_frame` is added. `FrameStream::new`
    keeps a ceiling of 1 MiB (`DEFAULT_MAX_BUFFERED_FRAME`), which only the
    client's request streams use.
  - `FrameStream::poll_next` decodes the frames already buffered before it
    reads more, and `poll_data` reads only into an empty buffer. A stream so
    holds at most one incomplete frame, within the ceiling, plus the chunk
    just read, however small its frames. Upstream made the same change to
    `poll_next` after 0.0.8 (hyperium/h3#344).
  - With reads only into an empty buffer, the end of the stream inside a
    DATA frame is always found by `poll_data`, and is `UnexpectedEnd`
    (H3_FRAME_ERROR). 0.0.8 reported it only when the frame's last bytes
    were still buffered as the end was read, and otherwise ended the body
    as if the frame were complete.
  - `max_buffered_frame(limit)` is `limit + 2`: the 2-byte QPACK field
    section prefix while the dynamic table is off. A field line never
    encodes longer than RFC 9114 section 4.2.2 counts it, unless its strings
    are Huffman-coded into more bytes than they decode to, so no encoder that
    picks the shorter form produces a HEADERS frame over the ceiling for a
    section under the limit.
- The ceiling on every server path is `max_field_section_size + 2`:
  request streams in `src/server/connection.rs` (`accept`), control and push
  streams in `src/stream.rs` (`into_stream`) and `src/connection.rs`
  (`poll_accept_recv`).
- What a refusal does:
  - The first HEADERS frame of a request over the ceiling takes the path of
    a decoded overflow (`src/server/request.rs`): it is answered 431, and
    `resolve_request` returns `StreamError::HeaderTooBig`.
  - After a 431, early or decoded, the receive side is stopped with
    H3_NO_ERROR (RFC 9114 section 4.1.1). Before, dropping the stream sent
    code 0, which is not an HTTP/3 error code.
  - A trailing HEADERS frame over the ceiling: STOP_SENDING
    H3_REQUEST_CANCELLED, and `recv_data` / `recv_trailers` return
    `HeaderTooBig` (`src/connection.rs`,
    `src/error/connection_error_creators.rs`).
  - Any other held type over the ceiling on a request stream, and any held
    type over it on the control stream: connection error H3_EXCESSIVE_LOAD.
- `src/buf.rs`: `BufList` keeps its byte count in every method that changes
  it, so `remaining()` is O(1) instead of a walk of the list. `Cursor` is
  unchanged.
- `src/proto/headers.rs`: the field section is collected with
  `HeaderMap::try_with_capacity` and `try_append`. More fields than a
  `HeaderMap` holds (24 576) is `HeaderError::TooManyFields`, a malformed
  message (H3_MESSAGE_ERROR), instead of a panic.
- `src/lib.rs`: the marker `VENDOR_FRAME_BOUND`, which the gateway reads at
  compile time. The `#[cfg(test)] mod tests;` line goes with `src/tests/`.
- `src/lib.rs`, `src/frame.rs`: the `held-bytes-probe` feature, off by
  default, records process-wide high-water marks of the bytes frame streams
  hold, before and right after each read, in `held_bytes_probe`. The gateway
  turns it on through its dev-dependency only, for
  `crates/gateway/tests/h3_frame_bound.rs`; a `cargo build` of the binary
  does not compile it.
- No warnings on the workspace toolchain: `'_` on elided lifetimes in
  `src/buf.rs`, `src/shared_state.rs`, `src/qpack/dynamic.rs` and
  `src/qpack/prefix_string/decode.rs`; in `src/stream.rs` an unused import,
  a binding used only with `tracing`, and a variant field that was never
  read. None changes behaviour.
- `Cargo.toml`: the dev-dependencies are trimmed to what the kept unit tests
  use, `http` asks for 1.1, the first release with the `HeaderMap`
  `try_*` methods, and the `held-bytes-probe` feature is declared.
  `version` stays `0.0.8`, so the patch matches.
- Unit tests are added in `src/buf.rs` (the count against a walk of the
  list, as a property test), `src/proto/frame.rs` (classification from the
  header, the ceiling at and one past the declared length, every held type,
  lengths past `u32`), `src/frame.rs` (unknown payloads discarded chunk by
  chunk, a 4 GiB unknown frame with nothing held, refusal and release,
  truncation, and small held and DATA frames read from a stream that always
  has more, with what is held checked after each) and
  `src/proto/headers.rs` (too many fields). The upstream tests in the kept
  modules still pass; those that called `Frame::decode` pass it a ceiling,
  the two unknown-frame tests check `SkipUnknown`, and
  `poll_data_unexpected_end` receives the buffered byte before the error.
- This section of the README is added. The upstream README follows it
  unchanged.
- Nothing else differs from the published package. Its
  `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml.orig` and `src/tests/`
  (which builds against the sibling h3-quinn source and cannot build from a
  package) are not copied.

To see the whole difference, compare with the registry copy:

```text
diff -r ~/.cargo/registry/src/index.crates.io-*/h3-0.0.8 vendor/h3
```

Run the unit tests (the crate is outside the workspace; this writes
`vendor/h3/Cargo.lock`, which is ignored):

```text
cargo test --manifest-path vendor/h3/Cargo.toml --lib --target-dir target/vendor-h3
```

## Keeping it

- **Two workspaces patch it.** The root `Cargo.toml` and `fuzz/Cargo.toml`,
  which is its own workspace, each carry the same `[patch.crates-io]` entry;
  without it the fuzz targets resolve the registry copy, which has no
  `VENDOR_FRAME_BOUND`, and gateway does not build there. Keep the two
  entries the same.
- **A bump fails the build on purpose.** A new h3 or h3-quinn that moves to
  another h3 leaves this patch unused, which cargo only warns about; the
  gateway's read of `h3::VENDOR_FRAME_BOUND` then stops the build. Re-apply
  the changes to that h3 here, run the unit tests above and
  `crates/gateway/tests/h3_frame_bound.rs`, and have the diff reviewed.
- **Drop it when upstream bounds frames.** Open upstream proposals
  (hyperium/h3#366, #377, #387) refuse held frames from their declared
  length and discard unknown frames as they arrive, with a looser default
  ceiling than this copy's. When a release carries such a bound, compare it
  against `crates/gateway/tests/h3_frame_bound.rs` before removing this
  directory, both `[patch.crates-io]` entries, the workspace `exclude` and
  the marker read in the gateway.
- The upstream code is kept as published; the workspace lints, `rustfmt` and
  clippy do not cover it. The changed and added lines add no `unwrap`,
  `expect`, panic or `unsafe`.

## Upstream README

# h3

An async HTTP/3 implementation.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/hyperium/h3/workflows/CI/badge.svg)](https://github.com/hyperium/h3/actions?query=workflow%3ACI)
[![Discord chat](https://img.shields.io/discord/500028886025895936.svg?logo=discord)](https://discord.gg/q5mVhMD)

This crate provides an [HTTP/3][spec] implementation that is generic over a provided QUIC transport. This allows the project to focus on just HTTP/3, while letting users pick their QUIC implementation based on their specific needs. It includes client and server APIs. Check the original [design][] for more details.

[spec]: https://www.rfc-editor.org/rfc/rfc9114
[design]: docs/PROPOSAL.md

## Status

The `h3` crate is still very experimental. While the client and servers do work, there may still be bugs. And the API could change as we continue to explore. That said, we eagerly welcome contributions, trying it out in test environments, and using at your own risk.

The eventual goal is to use `h3` as an internal dependency of [hyper][].

[hyper]: https://hyper.rs

### Duvet
This create uses the [duvet crate][] to check compliance of the [spec][].  
The generated [report][] displays the current status of the requirements of the spec.  

Get more information about this tool in the [contributing][] document.

[duvet crate]: https://crates.io/crates/duvet
[spec]: https://www.rfc-editor.org/rfc/rfc9114
[report]: https://hyper.rs/h3/ci/compliance/report.html#/
[contributing]: CONTRIBUTING.md

## Features

* HTTP/3 client and server implementation
* Async only API
* QUIC transport abstraction via traits in the [`quic`](./h3/src/quic.rs) module
* Runtime independent (h3 does not spawn tasks and works with any runtime)
* Supported QUIC implementations to date are
  [Quinn](https://github.com/quinn-rs/quinn) ([h3-quinn](./h3-quinn/))
  , [s2n-quic](https://github.com/aws/s2n-quic)
  ([s2n-quic-h3](https://github.com/aws/s2n-quic/tree/main/quic/s2n-quic-h3))
  and [MsQuic](https://github.com/microsoft/msquic)
  ([h3-msquic-async](https://github.com/masa-koz/msquic-async-rs/tree/main/h3-msquic-async))

## Overview

* **h3** HTTP/3 implementation
* **h3-quinn** QUIC transport implementation based on [Quinn](https://github.com/quinn-rs/quinn/)

## Getting Started

The [examples](./examples) directory can help get started in two ways:

- There are ready-to-use `client` and `server` binaries to interact with _other_ HTTP/3 peers. Check the README in that directory.
- The source code of those examples can help teach how to use `h3` as either a client or a server.

### Server

You can find a full server example in [`examples/server.rs`](./examples/server.rs)

### Client

You can find a full client example in [`examples/client.rs`](./examples/client.rs)

## QUIC Generic

As mentioned, the goal of this library is to be generic over a QUIC implementation. To that effect, integrations with QUIC libraries exist:

- [`h3-quinn`](./h3-quinn/): in this same repository.
- [`s2n-quic-h3`](https://github.com/aws/s2n-quic/tree/main/quic/s2n-quic-h3)
- [`h3-msquic-async`](https://github.com/masa-koz/msquic-async-rs/tree/main/h3-msquic-async)

## Interoperability

This crate as well as the quic implementations are tested ([quinn](https://github.com/quinn-rs/quinn-interop), [s2n-quic](https://github.com/aws/s2n-quic/tree/main/scripts/interop), [MsQuic](https://github.com/microsoft/msquic/tree/main/src/tools/interop)) for interoperability and performance in the [quic-interop-runner](https://github.com/marten-seemann/quic-interop-runner).
You can see the results at (https://interop.seemann.io/).

## License

h3 is provided under the MIT license. See [LICENSE](LICENSE).
