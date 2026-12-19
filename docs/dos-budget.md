# DoS budget

Every bounded resource in prx-waf, what its bound is, and — the part that
actually matters — **what happens when an attacker reaches it**.

This document is written for the person who has to put prx-waf in front of
production traffic and answer "which dimension can someone hurt us on". It is
not a tuning guide. A limit that rejects is a limit an attacker can use to deny
service to legitimate users; a limit that skips is a limit an attacker can use
to walk past detection. Both are listed, and which one a given limit is, is
stated for every entry.

Values are read from the source at the tree this document ships in. Where a
value is hardcoded, changing it requires a rebuild — that is called out,
because "just raise the limit" is not available to an operator for most of the
list below.

---

## How to read this

Every limit has an **exceed behaviour**, and there are only five in this
codebase. The whole document is easier once these are named:

| Behaviour | Meaning | Who it hurts |
|---|---|---|
| **reject** | the request is refused with a status code | availability — an attacker who can trip it denies service to that request only |
| **truncate** | the input is cut and inspection continues on the prefix | detection — an attacker hides payload past the cut |
| **skip** | the check does not run at all; the request proceeds uninspected by *that* check | detection — strictly worse than truncate, because zero bytes are examined |
| **degrade** | like skip, but the miss is recorded on the verdict (`degraded`) | detection, but observably |
| **drop+count** | a background record is discarded and a counter is incremented | observability — the request itself is unaffected |

Two things follow that are worth internalising before the tables:

* **Only a few limits in the request path reject (§1.1).** Everything else is
  truncate, skip or degrade. prx-waf is overwhelmingly fail-open by
  construction: it prefers to deliver an uninspected request over dropping a
  legitimate one. That is a defensible product decision, but it means most of
  the limits below are **detection-bypass budgets, not availability budgets** —
  the number tells an attacker how much payload to put past the cut.
* **Three groups of limits are configurable from `configs/default.toml`**:
  the Lane 2 work budget (§2.1), the request-body and Lane 1 bounds (§2.2) and
  the CRS body budget (§2.3). All three bind out of the box. A fourth small
  group is env-var only. Everything else needs a recompile.

---

## 1. Request-path size and count limits

### 1.1 The limits that reject

These are the places a client can be refused for a resource reason once a
request is being inspected. The whole-head limits further down act earlier.

| Limit | Value | Response | Where | Tunable |
|---|---|---|---|---|
| `MAX_HEADER_VALUES_PER_NAME` | 64 lines of one header name | **431** | `crates/gateway/src/context.rs:67` | no (rebuild) |
| `MAX_FOLDED_HEADER_BYTES` | 32 KiB folded per header name, after decoding | **431** | `crates/gateway/src/context.rs:79` | no (rebuild) |
| `MAX_INSPECTED_BODY_BYTES` | 10 MiB request body | **413** | `crates/gateway/src/context.rs:223` | env `PRXWAF_BODY_INSPECT_MAX_BYTES` |
| `MAX_H3_REQUEST_BODY` | 10 MiB (HTTP/3 buffer) | **413** | `crates/gateway/src/http3.rs:53` | no (rebuild) |
| Request content-type policy (CRS-920420, 920480, 920530) | media type on `[owasp] allowed_request_content_types` (default `*/*`) and not on `refused_request_content_types`; `charset` on `allowed_request_content_type_charsets`, or UTF-16/UTF-32 for JSON and XML only; no `charset*`; one `charset` | **403** at the default anomaly threshold (each rule PL1, critical) | `rules/owasp-crs/protocol-enforcement.yaml`; operator `not_in_policy` in `crates/waf-engine/src/checks/owasp.rs` | yes: the three lists; the allowlist per host (`defense_config.allowed_request_content_types`); rule overrides, per host too |

The content-type policy is a policy, not a size limit, but it is listed here
because it refuses requests on CRS hosts that passed before it (B59). It reads
only the request's `Content-Type` header, once per request: a request without
one is not refused by it. By default it refuses only the serialization formats
the WAF cannot read into, the shipped `refused_request_content_types`: YAML,
Java serialization, Hessian, AMF, MessagePack, CBOR, BSON, property lists,
Thrift, Avro, Python pickle, PHP serialization, Smile and WCF binary XML. The
shipped allowlist is `*/*`, so every other type passes; listing the types an
application takes, globally or per host, opts into upstream's parity, which
refuses the rest. The charset list (`utf-8`, `iso-8859-1`, `iso-8859-15`,
`windows-1252`, `us-ascii`) applies to every type; UTF-16 and UTF-32 pass only
for the JSON and XML bodies prx-waf transcodes. Its rules carry no budget
event; their hits show in the per-rule CRS detection metric.

Whole-head limits sit in front of these. They are enforced by the transport,
not by the gateway's own checks, and a head over the limit is refused before any
inspection runs:

| Protocol | Whole-head limit | Tunable |
|---|---|---|
| HTTP/1.1 | about 1 MiB (Pingora `MAX_HEADER_SIZE`) | no (rebuild) |
| HTTP/2 | `[proxy.http2] max_header_list_size_bytes`, default 64 KiB | yes, at least 1024, no upper bound |
| HTTP/3 | the same `[proxy.http2] max_header_list_size_bytes`, passed to h3 as `max_field_section_size`; an over-limit head is answered 431. The same value plus 2 bytes also bounds every frame h3 holds whole | yes, as for HTTP/2 |

HTTP/2 and HTTP/3 count a head the same way (name + value + 32 bytes per field,
RFC 9113 section 6.5.2 and RFC 9114 section 4.2.2), so one setting serves both.
On HTTP/3 the setting bounds the decoded request head and its inspection: an
over-limit head is answered 431 before any inspection and before any upstream
request. The HTTP/3 refusal is logged with the client address. Refusals of a
whole head at the transport level are not counted in the metrics on any of the
three protocols.

On HTTP/3 the same setting also bounds the frames the listener must hold whole
to parse them: a request's HEADERS and trailing HEADERS frames, and the frames
of the control stream. A frame that declares a length over the setting plus
2 bytes (the QPACK field-section prefix) is refused from its frame header,
before its payload is received:

- an over-limit request head gets the same 431;
- an over-limit trailer cancels the request stream, with no response and no
  upstream request;
- an over-limit control-stream frame closes the connection with
  `H3_EXCESSIVE_LOAD`.

Frames of unknown type are discarded as they arrive and are never held,
whatever length they declare. DATA frames are streamed, not held whole; the
body they carry is bounded by `MAX_H3_REQUEST_BODY`. Whatever the size of its
frames, a stream holds at most one incomplete frame within the limit plus the
data just received: the frames already received are taken before more is
read. A DATA frame cut short by the end of its stream is refused as a framing
error (`H3_FRAME_ERROR`, RFC 9114 section 7.1). These refusals are not
counted in the metrics either; the head and connection refusals are logged
with the client address. The listener gets this bound from a patched copy of
the `h3` 0.0.8 crate (`vendor/h3/README.md`), kept until an upstream release
carries an equivalent one. What HTTP/3 still leaves at quinn's defaults per
connection, the number of concurrent streams and the flow-control windows, is
in §5.3.

The header limits reject rather than truncate deliberately: a truncated header
fold *is* a bypass, so refusing is the only safe answer
(`crates/gateway/src/context.rs:24-28`). `MAX_FOLDED_HEADER_BYTES` bounds the
value the detectors read, so it is counted after the gateway decodes a non-UTF-8
value as Latin-1, which widens every byte 0x80-0xFF to two, and it applies to a
name's first line as much as to the lines folded onto it. Until the audit-V1 fix
a single line was never measured: 60 KiB of `0xff` in one header folded to a
120 KiB value with no refusal. Note the asymmetry — the **response**
side applies the same two constants but never refuses anything
(`crates/gateway/src/response.rs:323-331`); an oversized response header set is
simply delivered with the fold cut short.

The 10 MiB body ceiling is the one limit whose exceed behaviour an operator can
**invert**:

```
PRXWAF_BODY_INSPECT_OVERFLOW=reject   # default — 413, fail-closed
PRXWAF_BODY_INSPECT_OVERFLOW=log      # warn once, forward the rest UNINSPECTED
```

`log` is fail-open and exists for deployments that must accept bulk uploads.
If you set it, you have accepted that anything past 10 MiB is not scanned. The
switch emits one `warn!` per affected request
(`crates/gateway/src/proxy.rs:663-675`) and **no counter** — you cannot alert on
how often it fires.

`PRXWAF_BODY_INSPECT_MAX_BYTES=0` means *unlimited*, not *zero*
(`crates/gateway/src/context.rs:341`). The same is true of
`PRXWAF_RESPONSE_INSPECT_MAX_BYTES` (`crates/gateway/src/response.rs:465`).
Setting either to `0` removes the bound entirely. This is a foot-gun worth
knowing about before someone "disables" a limit by zeroing it.

A ceiling set *very* low interacts with the strict multipart check
(`BODY-200003`). Under `PRXWAF_BODY_INSPECT_OVERFLOW=log`, a ceiling that ends
inside the first part's header block (in practice below about 100–200 bytes)
leaves a first inspection window that holds no complete part, and the request
is refused with `403` as `no_parts`. Under the default `reject` such a body is
answered with `413` anyway, so the edge exists only with `log`. Keep the
ceiling in kilobytes or more.

### 1.2 Body inspection windows

| Constant | Value | Where |
|---|---|---|
| `BODY_PREVIEW_LIMIT` (request window) | 64 KiB | `crates/gateway/src/context.rs:136` |
| `BODY_WINDOW_OVERLAP` | 4 KiB | `crates/gateway/src/context.rs:143` |
| `MAX_INSPECTED_RESPONSE_BYTES` | 512 KiB | `crates/gateway/src/response.rs:85` |
| `RESPONSE_WINDOW_BYTES` | 64 KiB | `crates/gateway/src/response.rs:66` |
| `RESPONSE_WINDOW_OVERLAP` | 4 KiB | `crates/gateway/src/response.rs:73` |
| `RESPONSE_FLUSH_AFTER` | 100 ms | `crates/gateway/src/response.rs:95` |

The window is a **peak-memory bound, not a coverage bound**: the body is
scanned window by window up to the total ceiling, with 4 KiB of the previous
window replayed so a signature straddling a boundary is still matched. Peak
buffered bytes per in-flight request on the request path is therefore ~64 KiB,
not 10 MiB — which is what makes the 10 MiB ceiling affordable.

**Request bodies are withheld from the upstream until their window has been
scanned** (`crates/gateway/src/proxy.rs:632-640`). This is correct — nothing may
reach the origin unscanned — but it means request-body latency is additive, not
overlapped, and a large body pays scan time per window. This shows up directly
in the measured numbers for large-body workloads.

**An upstream retry restarts request-body inspection.** Pingora retries an
idempotent request whose upstream connection failed, as long as it still holds
every body byte read so far (at most 64 KiB), and replays those bytes before
reading on. The gateway then starts a fresh inspector, so the replay is
scanned again from byte 0, as the one body the new upstream receives, instead
of as more bytes after the first attempt's (`GatewayCtx::restart_body_inspection`).
Pingora makes at most 16 attempts per request (`ServerConf::max_retries`,
default 16, which prx-waf does not change), so the worst case is 15 replays of
at most 64 KiB each: under 1 MiB of extra scanning and 16 upstream connections
per request. Nothing else restarts inspection. Lane 2's per-request work
budget (§2.1) is not restarted: a replay spends it again, so a retried request
can reach `degraded` sooner. That is no new attack, since a client cannot
force a retry and padding the body before a payload already spends the same
budget.

**The response ceiling is 512 KiB and is truncate, not reject.** Past 512 KiB
the remainder is delivered uninspected; the partial view is flagged to the rules
via `ResponseCtx::body_truncated` (`crates/gateway/src/response.rs:517-523`).
Rejecting is deliberately not offered on the response side.

### 1.3 Parsers

All hardcoded. All fail-open except the structured-body scanner, which refuses
a JSON or XML body it cannot inspect (below). None of the others reject.

**multipart/form-data** — `crates/waf-engine/src/checks/multipart.rs` and the
resumable scanner `crates/waf-engine/src/checks/multipart/stream.rs`

| Limit | Value | Exceed behaviour |
|---|---|---|
| `MAX_BOUNDARY_LEN` | 70 bytes (RFC 2046) | `BODY-200003` (`invalid_boundary`) |
| `MAX_PARTS` (`stream.rs`) | 1000 parts per request | `BODY-200003` (`parts`) |
| `MAX_PART_HEADER_BYTES` | 8 KiB per part header block | `BODY-200003` (`part_header_bytes`) |
| `MAX_PART_HEADER_LINES` | 32 lines per part header block | `BODY-200003` (`part_header_lines`) |
| `MAX_PART_HEADER_LINE_BYTES` | 4096 bytes per part header line | `BODY-200003` (`part_header_line_bytes`) |
| `MAX_FORM_ARGS` (`waf-common`) | members per window | the window's further members are folded into one more member |
| field part and request `charset` (`stream.rs`) | ASCII-compatible or none: read as bytes; UTF-16 or UTF-32, declared on the part, on the request for a part without its own, or by byte-order mark: also transcoded, two readings at most, three when a mark of the other width opens a value whose `charset` fixes no byte order | a `Content-Type` the `charset` declaration rule refuses (§2.2: another name, two `charset` parameters, the word `charset` other than as the one parameter read, no media type, a backslash, a byte outside printable ASCII), a part `charset` other than a UTF-16 or UTF-32 request `charset`, UTF-16 or UTF-32 text that is not well-formed, or a `_charset_` field naming a charset that is not ASCII-compatible: `BODY-200003` (`part_charset`) on every host that reads bodies, counted under `multipart` / `part_charset` |

No part is dropped. A limit exceeded is a strict error, refused like
ModSecurity's rule 200003 on every host that reads bodies; a Lane-1-only host
refuses it in the charset floor (§2.2) with the same record, at the same
window, as every other strict error a CRS host refuses (the `Content-Type`
boundary errors, `no_parts` and every error the scanner finds in the body).
The scanner reads the rest of the body raw from there, so a host in
`log_only_mode` still has CRS inspect every byte; Lane 1 reads it as bytes. On such a
host the window that holds the error is read by the rules too, as ModSecurity
goes on after 200003 in `DetectionOnly`: the rule-hit audit log gets a 200003
line for the refusal and the rules' own lines, and the window's result stays
the refusal. A blocking host refuses before the rules read the window. The
scanner carries one envelope across all inspection windows. Between them it
holds, in heap (buffer capacity, which a flush does not shrink), about 128 KiB
for the open field, whose fragment buffer grows once to twice the 64 KiB
fragment; about 192 KiB with one transcoded reading, 256 KiB with two and 320
KiB with three. One field is open at a time, whatever the part count.

**Multipart part charsets.** A field's value is always shown as its bytes,
which is how PHP and Werkzeug read it. Other origins decode it: ASP.NET Core
and busboy by the part `charset`, ASP.NET Core by a byte-order mark first;
Jetty by the part `charset`, else the `_charset_` field, else the request's
`charset`; Tomcat and Django by the request's `charset` alone; Spring and
commons-fileupload by the part `charset` through their own parameter readers.
Tomcat decodes the part header block in the request's `charset` too; a UTF-16
or UTF-32 header block holds a NUL in every ASCII character, and the rule that
refuses a header line with a NUL (`invalid_part_header`) refuses it.
A field is also transcoded, per part, when its `Content-Type` names UTF-16
or UTF-32, when it has no `charset` and the request's `Content-Type` names
one, or when its value opens with a UTF-16 or UTF-32 byte-order mark. A
part's and a request's `Content-Type` are read by the declaration rule whole
bodies use (§2.2, "The `charset` declaration"), and the names are one table:
the UTF-16 and UTF-32 names on the table (`utf16`, `UTF_16`, `unicode`,
`ucs-2`, `UnicodeBigUnmarked`, `utf_16_le`, `X-UTF-16LE-BOM` and the rest),
matched on their letters and digits when the name holds no byte but letters,
digits, `-`, `_` and `.`; a space, a tab or any other byte inside a name is
refused (`unknown`), since Jetty and Undertow end an unquoted value at a space
and read the name before it. Each fixes a byte order when every origin that
accepts it reads it in one. An
empty `charset` (`charset=`, `charset=""`) declares nothing. The
field is read with the structured-body scanner's transcoder, in the mark's
form first, and in the declared byte order where that differs; a `charset`
that fixes no order (`utf-16`, `unicode`, `ucs-2`) is read in both orders,
with a mark or without. A part that names another `charset` than such a request's is
refused, since Tomcat and Django read it in the request's and Jetty in its
own; so is a request `charset` the rule refuses, at offset 0. The parameter
readers of Jetty, Spring and commons-fileupload treat a backslash, a quote and
a missing media type each their own way, and can find a `charset` the RFC 9110
reader does not; rather than follow each of them, the rule refuses every such
shape. A CRS host refuses a part or request `charset` in its CRS phase; a
Lane-1-only host refuses it in the charset floor (§2.2), from the scanner's
signal, with the same record at the same window, and a blocking one refuses a
request `charset` in the header phase. Bounds per reading are the transcoder's: under 4 bytes of a
cut code unit and one surrogate carried between windows, text at most twice
the bytes plus one character, fragmented at 64 KiB with a 4 KiB overlap like
every field value. So the readings add at most about four times a field's
bytes in text to what its bytes reading costs (six times with three
readings), and nothing for an ASCII-compatible field.

The CPU cost follows the text. Measured with a release build on a CRS-only
host, one field per request (minimum of three runs, one at 10 MiB), base being
the engine before part charsets were read:

| Field | Base | With readings | Ratio |
|---|---|---|---|
| 64 KiB of bytes `0x80 0x80`, the costliest bytes, no `charset` | 231 ms | 226 ms | 1.0 |
| the same, `charset=utf-16le` (one reading) | 229 ms | 342 ms | 1.5 |
| the same, bare `charset=utf-16` (two readings) | 225 ms | 461 ms | 2.0 |
| 64 KiB of ASCII, bare `charset=utf-16` | 5.7 ms | 224.5 ms | 39 |
| 1 MiB of `0x80 0x80`, no `charset` | 3,875 ms | 3,841 ms | 1.0 |
| the same, `charset=utf-16le` | 3,818 ms | 5,938 ms | 1.6 |
| the same, bare `charset=utf-16` | 3,980 ms | 8,061 ms | 2.0 |
| 1 MiB of ASCII, bare `charset=utf-16` | 112.6 ms | 3,877 ms | 34 |
| 10 MiB (the gateway ceiling) of `0x80 0x80`, no `charset` | 45,227 ms | 39,274 ms | 0.9 |
| the same, bare `charset=utf-16` | about the same as raw | 116,763 ms | 2.6 to 3.0 |
| 10 MiB of ASCII, bare `charset=utf-16` | about 1,100 ms | 44,662 ms | about 40 |

The worst case per body byte about doubles (2.6 times at 10 MiB), and ASCII
declared as `utf-16` costs about 35 times what plain ASCII does, as much as the
costliest bytes did before. A UTF-16LE field of CJK text, whose bytes are all
at or above 0x80, costs about 5.9 s/MiB, and 8.1 s/MiB under a bare `utf-16`.
The CRS body budget (§2.3) bounds this, and counts what causes it: each
reading's text is added to the text the budget allows for, so a field read
in two or three forms gets the allowance of the text it is read as, and
benign UTF-16 uploads, which the calibration harness measures, are not
refused for being read more than once.

A `charset` is ASCII-compatible when every byte below 0x80 that stands alone
is its ASCII character and no escape or shift sequence turns ASCII bytes into
other text: UTF-8, ISO-8859, windows-125x, Shift_JIS and code page 932,
EUC-JP, EUC-KR and code page 949, GBK, GB18030, Big5, KOI8, TIS-620, IBM866,
Mac Roman and Mac Cyrillic, under their WHATWG labels. A trail byte below 0x80
shows an ASCII character the origin does not read, so the bytes can only
over-detect. Every other `charset` is refused rather than read: an origin that
decodes UTF-7, an EBCDIC code page, ISO-2022 or HZ reads ASCII the bytes do
not show (an escape inside a keyword is dropped on decoding). The CRS's own
part-charset rules, 922100 and 922110, were never converted, so nothing else
flags a part's charset. A file part's charset is not read.

**Multipart residual: a file part without a part `Content-Type`.** formidable
3.x (and koa-body and the frameworks built on it) reads a part that has a
`filename` but no `Content-Type` as a form field. The engine, like
ModSecurity, PHP, Werkzeug and busboy, reads it as a file: its name reaches
the file-name rules, its content no `ARGS` rule. Inspecting every untyped file
part as a field would refuse binary uploads from clients that send no part
`Content-Type` (Python `requests`, .NET `StreamContent`, OkHttp), and a
text-only bound is defeated by one leading NUL or a file signature. An
application on formidable should take user input from `fields` only for parts
it expects as fields. A per-host switch that also reads such parts as fields
is a possible follow-up. A part with an *empty* `filename` is a field to
busboy, and to formidable when the part has no `Content-Type`; the engine
reads its content as a field either way.

**Structured-body scanner (CRS JSON and XML)** — `crates/waf-engine/src/checks/body_processors.rs`

The scanner streams. It keeps its JSON or XML lexer in the request's
inspection state and carries it from one gateway window (§1.2) to the next, so
a structured body is inspected up to the body ceiling (10 MiB), not up to a
parser cap. Between windows it holds a few KiB per request (the open value's or
comment's 4 KiB tail, the name path, the container stack, a code unit cut by
the window end, the state of a second JSON scanner for a body read in two
encodings, with the same bounds), plus at most one 64 KiB
incomplete XML construct. Each window
contributes the `ARGS_POST` members (or `XML:` text and attributes) whose
bytes arrived in it. An open JSON value or comment is flushed at every window
end, so nothing in a JSON body waits for the end of the body; an XML construct
still incomplete when the body ends is never inspected, which is harmless
because origins reject an unterminated construct.

Routing: `application/json…`, `text/json` and `application/*+json` go to the
JSON scanner by their `Content-Type`, except an envelope stream of the
streaming RPC types `application/connect+json`, `application/grpc+json` and
`application/grpc-web+json` (sent without a `charset` and starting with a flag
byte `00` or `01`), which is sniffed, a root string opening it too (R11);
`text/xml`, `application/xml` and `application/soap+xml` go to the XML scanner
(upstream rule 200000), unless the body's first significant byte is `{` or `[`,
in which case it is read as sniffed JSON. A `multipart/*` media type is read
as multipart whatever its parameters name; when the header also names one of
those XML types, the body is also read as XML beside the envelope, and that
reading refuses nothing. Any other type no processor claims
(missing, `text/plain`, `application/octet-stream`, and urlencoded, which then
gets both processors) is *sniffed*: it is read as JSON when its first
significant byte is `{` or `[` (whitespace, including NUL bytes and Unicode
whitespace such as U+00A0 and U+3000, a BOM, comments and the XSSI prefixes
`)]}'`, `)]}',`, `for(;;);` and `while(1);` may come first), and, except under
`text/html` and `application/xhtml+xml`, as XML when it is `<`. The JSON
dialect is lenient (BOM, comments, single quotes, unquoted keys, trailing
commas, `NaN`, lone surrogates, trailing values, JSON5 escapes) because origins
are. The text of every comment is inspected as an anonymous value, so a parser
that ends a comment elsewhere cannot hide a member in it.

Encodings: a UTF-16 or UTF-32 byte-order mark, or the RFC 4627 zero-byte
pattern of the first four bytes, makes the scanner transcode the body to UTF-8
as it streams (bounded: at most twice the window, one cut code unit carried
between windows, invalid sequences to U+FFFD), and Lane 1 also reads such a
body, or one whose `charset` names UTF-16 or UTF-32, transcoded
(`body(transcoded)`, in the encoding its first window decides, §2.2). A routed body's `charset` parameter must
be on an allowlist and agree with the bytes: for JSON `utf-8`, `us-ascii` and
the UTF-16 / UTF-32 names; for XML `utf-8`, `us-ascii`, `iso-8859-1`
(transcoded) and the UTF-16 names, the same list applying to the XML
declaration's `encoding`. A byte-order mark decides on its own. The zero-byte
pattern alone does not: the same bytes read as UTF-8 by an origin that skips
NULs (Json.NET between tokens) can be another document. A routed JSON body is
transcoded on that pattern only when its `charset` names UTF-16 or UTF-32 and
the pattern is that of the form the `charset` names (its byte order;
little-endian for `utf-16`, as ASP.NET Core decodes it; either order for
`utf-32`), because the origin decodes the body in the declared order; it is
refused (`charset`) otherwise. A sniffed body's `charset` is not read: the body
is transcoded by its bytes, and when only the zero-byte pattern chose the
encoding, its UTF-8 reading with the NULs removed is read as well, by a second
JSON scanner under the sniffing rule. That reading is inspected only when it
opens a JSON document (its first significant byte is `{` or `[`), and is
dropped as soon as it shows that it does not. A binary body whose first non-NUL
significant byte is `{` or `[` therefore gets the same sniffed-JSON treatment
as a UTF-8 body that starts that way (R9). The same applies to a routed JSON
body refused that way, so `uninspectable_body = "allow"` still inspects both
readings. A routed XML body has no second reading: XML processors reject a NUL.

**Residual R7: sniffed bodies ignore the `charset`.** A body under an unclaimed
type (`text/plain`, `application/octet-stream`, none) is read by its bytes
alone, so `text/plain; charset=utf-7` with a UTF-7 JSON document is read as the
raw UTF-7 bytes. There is no UTF-7 decoder, and a sniffed body never fails
closed; the charset floor (§2.2) refuses `charset=utf-7` and every other name
no table holds on every host that reads bodies, so this is a `log_only`
host's reading. The same holds for a declared UTF-16 or UTF-32 `charset`:
`text/plain; charset=utf-16le` is read by its bytes, so a UTF-16LE document
that opens with U+3000 (`00 30 …`) is read as UTF-16BE by the scanner; Lane 1
reads it in the declared order (§2.2), and a CRS-only host refuses it
(`uncovered`). The JSON
readers of Spring and ASP.NET Core do not accept these types, and `JSON.parse`,
Python's `json` and Gson skip only JSON whitespace, so no known origin reads
the other document. Under a JSON or XML type the same `charset` is refused
(`charset`).

**Residual R8: entities composed from other entities.** Internal entities are
never expanded (see XML entity expansion below); each declaration's literal
is inspected as written. An entity whose value references other entities is
therefore inspected in pieces, while an origin that expands entities joins
them. A routed body that declares an entity is refused (`xml_entity`), so
this concerns sniffed XML bodies, which never fail closed, and routed ones
forwarded under `uninspectable_body = "allow"` or `log_only_mode`.

**Residual R9: the UTF-8 reading of a body whose encoding only its zero bytes
suggest.** Such a body has no byte-order mark, a NUL among its first four bytes
and an unclaimed type. It is read twice: transcoded as UTF-16 or UTF-32, as
Python's `json.loads` and Jackson read it, and as UTF-8 with its NULs removed,
as Json.NET reads it. The UTF-8 reading is inspected only when it opens a JSON
document under the sniffing rule. A binary body whose first non-NUL significant
byte is `{` or `[` is therefore read as JSON, just as a UTF-8 body that starts
that way is. A length-prefixed binary format can start that way for some
lengths (for example a gRPC frame whose message length begins with the byte
`0x7B` or `0x5B`), and CRS then reads it as JSON text, which can refuse it at
paranoia level 1 (for example gRPC messages of 23 296 to 23 551 and 31 488 to
31 743 bytes, about 0.8 % of sizes between 256 bytes and 64 KiB). Of the 256
values of the first byte after the zero bytes, only those two open the reading.
A UTF-8 binary body that starts with `{` or `[` is refused the same way under
the sniffing rule. The operator's lever is a path-scoped exclusion for the
endpoint. A benign BOM-less UTF-16 or UTF-32 JSON document with non-ASCII text
(CJK, for example) opens in both readings. Its UTF-8 reading is noise and can
score at paranoia level 2 or higher. Senders avoid the second reading with a
byte-order mark, or with a JSON `Content-Type` whose `charset` names the
encoding (`application/json; charset=utf-16`). The `charset` of an unclaimed
type is not read (R7), and a JSON type with neither is refused (`charset`).

**Residual R10: Gson's `#` comments.** Gson reads leniently by default and
skips `#` end-of-line comments before a value; the sniffing rule does not, so
a body under an unclaimed type that opens with a `#` line is not read as JSON,
and a JSON document behind it reaches CRS only through the rules that read the
body as text. Adding `#` to the skip set would read the comment text of every
shell script, YAML or INI file sent as `text/plain`, so it waits for a
follow-up that runs a false-positive sweep of `#`-prefixed text uploads first.

**Residual R11: enveloped streaming JSON.** `application/connect+json`,
`application/grpc+json` and `application/grpc-web+json` put a 5-byte envelope
(a flag byte and a big-endian length) before each JSON message. A body under
these types that starts with a request flag byte (`0x00` or `0x01`), sent
without a `charset`, is read as an envelope stream: it is sniffed, because
routed as JSON every such request would be refused (`charset`, the zero bytes
of the envelope). Any other body under these types is routed as JSON, as
origins that read `application/*+json` read it; an envelope stream sent with a
`charset` is therefore refused. A body without a `charset` whose first byte is
`0x00` is read as an envelope stream even when it is not one. It is read by its
bytes, as Jackson and Python choose the encoding of a body without a `charset`,
and as UTF-8 with its NUL bytes removed, as Json.NET reads it, where a JSON
string also opens the reading. An origin that decodes such a body as UTF-16LE
without being told reads another document (for example a UTF-16LE document that
opens with U+3000, `00 30 7B 00`); Spring, ASP.NET Core, Express and Python's
`json` do not. For most message lengths an envelope stream opens no JSON
document. Its messages then reach CRS only through the rules that read the body
as text (`REQUEST_BODY`) and, up to the data limit (§2.2), the native
detectors, so SQL injection inside a message is not seen by the CRS rules that
read `ARGS`, as in v0.3.0 for every `+json` type. When the first message's
length bytes, NULs removed, are whitespace, `{`, `[`, `"` or `'` (for example
lengths 9, 10, 13, 30, 32, 34, 39, 91 and 123), the body's UTF-8 reading opens
and the messages are read as JSON members (R9). Such a benign stream passes at
paranoia level 1 and is likely to be refused at paranoia level 2 (in our
probes, 50 of 52 opened streams over four message shapes; the same messages
sent as one JSON array were refused at paranoia level 2 in three of the four).
A reader that understands the envelope is a follow-up.

**Note: JSON behind a leading comment under an XML type.** A body under an XML
type is read as JSON only when its first significant byte is `{` or `[`. One
that opens with a comment, an XSSI prefix, a NUL or Unicode whitespace is read
as XML, where the JSON is text outside the root element, inspected without its
JSON escapes decoded.
Unlike sniffing (above), the XML route does not skip those openings.

XML attribute values reach `XML:/*` as well as `XML://@*`, namespace
declarations included (ElementTree puts the URI into the tag name, and a DOM
that is not namespace-aware returns it as an attribute), a deliberate
departure from upstream: the CRS injection rules read `XML:/*`, and only a few
rules read the attribute collection. Markup the XML scanner cannot parse (an
XML error) or carry (a construct over `XML_CARRY_MAX_BYTES`) is not skipped:
its bytes up to the next `>` are inspected as `XML:/*` text, references
decoded, routed or sniffed, as literal extraction does for JSON.

| Limit | Value | Exceed behaviour |
|---|---|---|
| `JSON_MAX_DEPTH` | 512 levels | routed body: **fail-closed** (`json_depth`); sniffed body: literal extraction. Scanning continues either way, so a sibling after a deep decoy is still seen |
| `MAX_JSON_ARGS` | 512 named members per window | the rest of that window folded into **one anonymous member** (`key=value` entries joined by a space) — values still seen by `ARGS` rules, names not seen by `ARGS_NAMES` rules |
| `JSON_NAME_BYTES_PER_WINDOW` | 64 KiB of names per window | same fold |
| `JSON_NAME_MAX_BYTES` | 1 KiB per name | name shortened from the left at a segment boundary; the leaf's own key is kept |
| `JSON_KEY_NAME_BYTES` | 256 bytes of a key in a name | a longer key is also inspected in full as a value |
| `FRAGMENT_BYTES` / `FRAGMENT_OVERLAP_BYTES` | 64 KiB / 4 KiB | a long value, comment or extracted text is emitted in fragments sharing 4 KiB, so any substring up to 4 KiB lies in one fragment |
| `XML_CARRY_MAX_BYTES` | 64 KiB | CDATA and comments stream and never hit it; a start tag, PI, XML declaration or DOCTYPE longer than this: **fail-closed** (`xml_markup_bytes`), and its bytes inspected as text up to its `>` |
| `REFERENCE_NAME_MAX_BYTES` | 32 bytes | a reference in an entity or attribute literal, or in skipped markup, whose name (leading zeros of a numeric one not counted) is longer stays as written; the longest valid one has 8 bytes |
| `MAX_XML_ATTRS` | 512 attribute values per window | the rest folded into one member |
| `XML_TEXT_OVERLAP_BYTES` | 4 KiB | the previous window's text tail is replayed ahead of the next window's text |
| `MAX_FORM_ARGS` (`waf-common/src/types.rs:83`) | 256 urlencoded params | remainder folded into **one anonymous member** — values still seen by `ARGS` rules, names not seen by `ARGS_NAMES` rules |

`MAX_PARSE_INPUT_DEPTH` (64 bracket levels) and `nesting_depth` stay in this
file for Lane 2's extractor below; the CRS scanner has no recursion to guard.

**Fail-closed: `[content_security] uninspectable_body`.** A body routed by its
`Content-Type` (never a sniffed one) that the scanner cannot fully inspect is
refused with `403`, rule `BODY-200002`, the role `ModSecurity` rule 200002
plays for `REQBODY_ERROR`. The conditions are: a byte the lenient dialect
cannot place inside the first JSON value (`json_syntax`), nesting deeper than
512 (`json_depth`), a `charset` parameter off the allowlist, given twice, or
naming UTF-16 / UTF-32 for bytes that are not, or a JSON body that shows the
UTF-16 / UTF-32 zero-byte pattern with neither a byte-order mark nor such a
`charset` (`charset`), an XML error
(`xml_syntax`), an oversized XML construct (`xml_markup_bytes`), UTF-32 or
EBCDIC XML or an XML declaration whose `encoding` is off the allowlist or
disagrees with the bytes (`xml_encoding`), a DOCTYPE that declares an entity
(general or parameter) or an attribute list, or names an external subset
(`xml_entity`), and a
caller that skipped bytes between windows (`window_desync`). Not refused:
dialect deviations, trailing data, the member fold, long values, a body that
simply ends early, invalid UTF-8 inside strings, a UTF-16 / UTF-32 body with a
byte-order mark or a `charset` naming its encoding (it is transcoded), and
every sniffed body. Once the JSON dialect fails, CRS is handed
the rest of the body as text, JSON-unescaped once and fragmented like a long
value, besides every quoted literal. The decision runs after CRS, so a body
that also carries an attack keeps its CRS attribution, and it applies where
the host's CRS is on; `xml_encoding` and `xml_entity` apply on every host that
reads bodies (§2.2, "Hosts without the CRS"). A host in `log_only_mode` logs instead of
refusing. `uninspectable_body = "allow"` (default `"block"`) forwards such
bodies, counted (`structured_body/opt_out_allow`) and WARNed at most every
30 s, while CRS keeps reading their text. The key is global and is
honoured whether or not Lane 2 is enabled. Under
`PRXWAF_BODY_INSPECT_OVERFLOW=log` (§1.1) the bytes past the 10 MiB ceiling
are forwarded uninspected for every content type, as that setting says; the
scanner never sees them and does not override that choice.

**Residual R6: paranoia 2 and the fold.** At paranoia level 2 or higher, very
large JSON arrays (more than 512 leaves in one 64 KiB window) are inspected
through the fold as one combined value, and PL2 rules that score a value as a
whole (observed: CRS-932200, CRS-942200, CRS-942430) can fire on benign data.
Paranoia 1, the shipped level, is not affected. For such endpoints, stay at
PL1, add a path-scoped rule exclusion, or set `uninspectable_body` and the body
limits as fits. Upstream `ModSecurity`'s recommended configuration
(`SecArgumentsLimit 1000` with rule 200007) refuses such bodies outright.

XML entity expansion: there is no billion-laughs counter, and none is needed —
custom `<!ENTITY>` DTD definitions are never expanded, only predefined and
numeric character references are resolved. A declaration's literal value (an
entity's value, an `<!ATTLIST>` default) is added to the inspected text once,
where the DOCTYPE is, and a routed body that declares an entity or an
attribute list is refused (`xml_entity`). Expansion amplification is
therefore impossible rather than counted; what remains is the cost of
decoding the literals, which is linear: the search for a reference's `;`
stops after `REFERENCE_NAME_MAX_BYTES` and at the next `&`, so each byte is
examined a bounded number of times (a unit test pins the count). A body of
repeated DOCTYPEs whose entity literals are 60 KiB of `&` costs 19 ms per
4 MiB in a release build (9 ms per 2 MiB), in line with the other shapes,
which take at most 33 ms per 4 MiB; with the unbounded search it cost
5.9 s.

**Lane 2 structured extractor** — `crates/waf-engine/src/checks/content_security/struct_extract.rs`

`MAX_EXTRACT_INPUT_BYTES` 64 KiB (`:99`, whole extraction skipped),
`MAX_STRUCT_DEPTH` 32 (`:85`), `MAX_GRAPHQL_RAW_OPENS` 256 (`:94`, GraphQL parse
declined, falls back to whole-body view), `MAX_MULTIPART_PARTS` 256 (`:103`,
Lane 2's own copy, independent of the Lane 1 constant), `MAX_VALUE_NODES` 256
(`:107`).

**Lane 2 detectors** — `crates/waf-engine/src/checks/content_security/detectors.rs`

`AST_MAX_INPUT_BYTES` 256 B (`:1836`), `MAX_AST_NESTING` 12 (`:1819`),
`SHELL_AST_MAX_INPUT_BYTES` 2 KiB (`:2263`), `SHELL_MAX_NESTING_DEPTH` 20
(`:2280`), `SHELL_WALK_MAX_DEPTH` 32 (`:2268`), `SHELL_MAX_WORD_PARSES` 32
(`:2286`), `XSS_MAX_INPUT_BYTES` 16 KiB, `XSS_MAX_ELEMENTS` 256 start tags,
`XSS_MAX_END_TAGS` 256, `XSS_MAX_ATTRIBUTES_PER_TAG` 64 and
`XSS_MAX_PARSE_WORK` 24 576 work units (`xss_dom.rs`, `xss_dom/parse.rs`).

**The HTML parse is charged in work units, as it runs.** The XSS DOM detector
hands each view that looks like markup to `html5ever`, whose tokenizer is linear
but whose tree builder is not: every start tag scans the stack of open elements,
the list of active formatting elements, or both, so a parse costs O(elements x
open depth), and its recovery paths grow the tree itself faster than the input.
The adoption agency clones formatting elements for a misnested end tag, or for
an `<a>` or `<nobr>` while one is open; reconstruction rebuilds every open
formatting element, attributes included, in front of the next text after the
element that held them closes; and every formatting start tag (`b`, `i`,
`font`, `nobr` and the like) is compared with each entry of the list of active
formatting elements, cloning and sorting both attribute lists ("Noah's Ark").
Bytes bound none of that, and three review rounds found three such paths that a
byte pre-scan did not model; the last, reconstruction, rebuilt 45 formatting
elements of 64 attributes in front of each of 210 paragraphs: 46 ms in one
detector call, 101 ms with the document reparse, inside every pre-scan cap.
Since B10 fix round 3 the detector drives `html5ever`'s tokenizer and tree
builder itself, exactly as scraper's `Html::parse_fragment` and
`Html::parse_document` do, around scraper's tree sink wrapped in a meter, and
charges the work the tree builder actually does:

| Charged | Units |
|---|---|
| a tag token, at the gate, whatever the tree builder then does with it (end tags and the tags it ignores included) | 1 per attribute, `ceil(a² / 64)` for a tag of `a` attributes, and 1 per 16 attribute-value bytes |
| an element built: a start tag, a clone, the `<p>` a `</p>` builds | 1, plus 1 per attribute and 1 per 16 attribute-value bytes |
| attributes merged into an element (a repeated `<html>`, or `<body>` in the document reparse) | the same, plus, for each attribute the element does not hold yet, 1 per 16 attributes it holds |
| a node appended or inserted; a comment, doctype or processing instruction; a node removed | 1 |
| children moved to a new parent | 1, plus 1 per child |
| tree-builder lookups (an element's name, node identity) | 1 per 16 |
| a parse error | 1 |
| a formatting start tag's Noah's Ark comparisons | 1 per 3 attributes cloned or entries passed, charged before the comparisons run |

An attribute costs about two of the calibrated 148 ns: the tokenizer checks it
against the tag's earlier attributes and interns its name as an atom, and
scraper sorts it into the new element or, for a merge, searches the element's
sorted attributes for it, in each parse that reads it. The gate charges the
tokenizer's unit, and the duplicate check, which is quadratic in the tag's
attributes, for every tag token, so the tags the tree builder ignores pay for
them too (B10 review R3c-2, B10b design, section 4.3); the sink charges the
other unit for each element built or merged into, clones included. Charged at
one unit in all, attribute-heavy tags ran at about 275 to
300 ns per unit. Alone that did no harm, because a view's bytes stop them at
about 11 000 units, but the worst-case search found a mix that it did: 56
`<html>` tags of 64 names the root already held, then 18 Noah's Ark tags, were
admitted at 23 629 units and took 4.1 ms, the held-name tags filling the view
at few units per byte and Noah's Ark spending the rest of the budget at many
(B10 design, Addendum 1, A1.8). At two units the held-name tags run at about
142 ns per unit and that mix is declined.

One budget of `XSS_MAX_PARSE_WORK` = 24 576 units covers one detector call,
the fragment parse and the document reparse together. A unit costs 20 to about
145 ns of parse, walk and token detection on the measuring host, depending on
the path (attribute-heavy tags and Noah's Ark are the costliest; the timing
harness prints the figure for every row with `--features test-support`). When the
budget is spent, the parse is stopped at the next tag and its partial tree is
dropped, and the view is declined like an oversized one; if only the document
reparse runs out, the fragment's findings stand. The Noah's Ark charge is the
one cost the sink cannot see, so a token gate between the tokenizer and the
tree builder charges it for every formatting start tag before forwarding it,
from an upper bound on the list: one pool across the formatting names, in which
a signature (name and attributes) counts at most three times, because the list
keeps at most three identical entries. That keeps ordinary rich text cheap: 255
closed `<b>x</b>` cost 1 212 units. `<a>` is not charged there. An `<a>`
start tag first runs the adoption agency on any open `<a>`, but when that runs
out of its eight iterations a clone of the old `<a>` stays in the list, and
every later `<a>` is compared with it uncharged (B10 review R3-2). What bounds
those comparisons is the 256-start-tag cap together with the budget, not
html5ever: the costliest such view the search found, 25 groups of an `<a>` of
63 attributes, `x` and 8 `<div>`, takes 2.54 ms at 23 715 units, and 28 groups
of an `<a>` of 64 attributes, 2.9 ms at 23 660 units before attributes cost
two units, are now declined. Charging every `<a>` would make link-heavy
pages pay, because the gate cannot see which `</a>` removes an entry.
**Raising the start-tag cap requires charging `<a>` first** (the B10 design's
decision O2), for example each `<a>` start tag while the gate has seen more
`<a>` start tags than `</a>` end tags.

Before any parse, one linear pre-scan still declines, in microseconds, a view
with more than 256 start tags (`<` followed by a letter), more than 256 end tags
(`</` followed by a letter; well-formed markup has at most one per element), or
a tag with more than 64 attributes. The attribute cap bounds the tokenizer's
check of each new attribute against the tag's earlier ones, which is quadratic,
runs before the tree builder sees the tag, and so is not metered; the tag caps
decline floods the meter would only stop after spending its budget. `</p>` and
`</br>` no longer count as elements: the meter charges the elements they build,
and counting them declined ordinary articles and forum pages. Fix rounds 1 and
2's formatting-work and clone-work caps are gone; the meter charges that work
directly. The pre-scan follows the tokenizer's tag states, and every reading of
them at once, so a quote or a tag in a comment cannot hide the attributes after
it (B10 review F1). A tag that is opened and never closed adds one to the depth,
so the start-tag count bounds the nesting depth; there is no separate depth cap.

Ordinary markup stays far below the budget, measured by the unit tests
(`benign_markup_is_parsed_with_margin`, with the B10b gate charge):

| View | Bytes | Units |
|---|---|---|
| article, 31 sections (248 elements; declined before round 3) | 4 868 | 1 309 |
| forum, 40 quotes (declined before round 3) | 4 060 | 1 128 |
| 90 links of 10 attributes | 15 700 | 3 219 |
| 200 inline runs and one link of 9 attributes | 2 860 | 1 969 |
| syntax highlighting, 250 spans | 12 554 | 2 468 |
| email document, with the document reparse | 4 084 | 1 957 |
| rich text, 255 closed `<b>` / `<i>` / `<code class>` | 4 750 | 2 786 |
| 255 nested `<div>` | 1 275 | 4 633 |
| lazy gallery, 60 `<img>` with `data-src` and `data-srcset` | 9 657 | 1 523 |
| web components, 40 `<ion-item>` with `<ion-label>` | 2 931 | 442 |
| a product grid of 60 `<li>` of 3 `data-*` attributes as a whole document, both parses | 7 167 | 2 529 |
| synthetic: 120 `<font>` with all-distinct styles, the largest benign shape found | 6 720 | 18 215 |

The synthetic `<font>` email is the benign shape closest to the budget: 18 215
units, 74.1 % of it, 217 units under the three quarters the test holds
synthetic shapes to; ordinary views peak at 4 633 units (255 nested `<div>`),
18.9 % of it. The gallery, web-component and product-grid views are the ones
that use the parser's shared name table most (below): they make 480, 972 and
1 440 of the 2 560 updates a call may make, and 240, 480 and 480 of the 1 024
on one name.

Cost of one unbounded parse (scraper's own, no meter), release build, thread
CPU time, min / median of 15 (`tests/lane2_html_cost_timing.rs`,
`html_parse_cost_by_shape`), and what the detector does with the view:

| Shape | Bytes | Start tags | Elements built | One unbounded parse | Detector |
|---|---|---|---|---|---|
| nested `<div>` (the audit's V1) | 16 380 | 3 276 | 3 278 | 14.8 / 14.8 ms | declined (pre-scan: start tags) |
| nested `<div>` | 1 280 | 256 | 258 | 0.12 / 0.13 ms | parsed |
| article (headings, links, lists) | 10 082 | 512 | 514 | 0.17 / 0.18 ms | declined (pre-scan: start tags) |
| adoption agency, `<b><p>` ... `</b>` | 1 938 | 256 | 8 260 | 1.07 / 1.07 ms | declined (parse work) |
| `<p>`, 45 `<b>` of 64 attributes, 210 `<p>x` (review round 2, R2-1) | 11 807 | 256 | 9 708 | 38.2 / 38.5 ms | declined (parse work) |
| `<p>`, 30 `<b>` of 64 `onz…` attributes, 225 `<p>x` | 11 987 | 256 | 7 008 | 22.9 / 23.1 ms | declined (parse work) |
| 28 x (`<a>` of 64 attributes, 8 `<div>`) | 7 936 | 252 | 470 | 2.6 / 2.7 ms | parsed |

What one detector call costs is what matters for the deadline (§2.1), and it is
more than one parse: a view that opens `<body`, `<frameset>` or `<html>` is
parsed a second time as a document, and the JS token detector runs after the
DOM detector on the same view. The XSS DOM detector and the JS token detector
on one view, release build, thread CPU time, min / median of 15
(`xss_detector_cost_by_shape` with `--features test-support`, which also
prints each view's parse-work units; at `a2c8bf3`, load average about 2 on 12
cores; "Before" is the fix-round-3 design's measurement at 12cd704, load 7-12,
for the two pre-scan rows this table's earlier figure, and for the R3 rows the
round-3 review's at 0663571; the S rows are the B10 design's search shapes,
compared per family below). These are B10's figures: since B10b the gate also
charges each tag's attributes (above), so the rows of tags with many
attributes spend more units, and the tags the tree builder ignores (S1
control, S4 after `x`, S5 `=1`) are no longer nearly free; the costliest calls
measured since are the ones below the table:

| Shape | Before | Now | Units | Decision |
|---|---|---|---|---|
| one tag, 3 330 distinct attributes | 2.5 µs | 2.0 µs | 0 | declined (pre-scan: attributes) |
| 255 `<div>`, then `</p>` to 16 KiB | 16 µs | 20 µs | 0 | declined (pre-scan: end tags) |
| R2-1: `<p>`, 45 `<b>` of 64 attributes, 210 `<p>x` | 46.0 ms | 2.23 / 2.36 ms | 24 697 | declined (parse work) |
| the same with `<body>` | 101.4 ms | 2.22 / 2.38 ms | 24 698 | declined (parse work) |
| 210 `<div>`, 45 `<b>` of 64 attributes, 210 `</div>x` | 52.7 ms | 2.04 / 2.17 ms | 24 940 | declined (parse work) |
| the same pops as `<li>x`, `<dd>x`, `<table>x`, `<h1>x`, `<button>x`, `<option>x`, table cells; `<font>`, `<strike>`, `<code>` for `<b>` | 4.8-53 ms | 2.20-2.27 / 2.32-2.40 ms | 24 697-24 704 | declined (parse work) |
| header: `<body><p>`, 64 `<b>` of 31 attributes, 190 `<p>x` (7.9 KiB) | 48.7 ms | 1.50 / 1.59 ms | 25 104 | declined (parse work) |
| 28 x (`<a>` of 64 attributes, 8 `<div>`) | 3.9 ms | 1.52 / 1.58 ms | 24 866 | declined (parse work); parsed at 23 660 units before attributes cost two |
| the same with `<body>` | 5.6 ms | 1.47 / 1.58 ms | 24 867 | declined (parse work) |
| 28 x (`<nobr>` of 64 attributes, 8 `<div>`) | 2.9 ms | 1.20 / 1.30 ms | 25 863 | declined (parse work) |
| 32 `<b>` of 63 attributes, 223 `<div>`, 32 `</b>` (round 2's clone cap) | 4.2 ms | 2.72 / 2.87 ms | 25 645 | declined (parse work) |
| `<p>`, 30 `<b>` of 59 attributes, then a tokenizer-error flood to 16 KiB | 3.1 ms | 2.90 / 3.03 ms | 24 577 | declined (parse work) |
| twelve formatting names, 103 tags of 59 attributes, `<p>x` | 0.14 ms (declined) | 0.64 / 0.69 ms | 25 444 | declined (parse work) |
| `<p><a href="javascript:…">` of 15 KiB, 253 `<p>x` | 14.2 ms | 0.13 / 0.14 ms | 25 137 | declined (parse work) |
| `<p>`, 30 `<b>` of 64 `onz…` attributes, 225 `<p>x` | 47.3 ms | 2.16 / 2.24 ms | 27 171 | declined (parse work) |
| `<a>`, then NUL to 16 KiB | 1.3 ms | 1.12 / 1.14 ms | 24 577 | declined (parse work) |
| `<body """…` to 16 KiB | 2.1 ms | 1.93 / 1.97 ms | 24 577 | parsed, reparse declined |
| R3-1: 76 `<html>` of 64 new attribute names, descending (16 312 B) | 18.0 ms | 0.64 / 0.67 ms | 27 304 | declined (parse work) |
| the same names on `<body>` after `x` (document reparse only) | 9.9 ms | 1.55 / 1.62 ms | 27 237 | parsed, reparse declined |
| 41 `<html>` of 64 new names, the 8 KiB header form | 5.1 ms | 0.55 / 0.60 ms | 27 304 | declined (parse work) |
| R3-3: 28 misnested `<a>` run out on a last `x`, then NUL to 16 KiB | 3.5 ms | 1.51 / 1.64 ms | 24 866 | declined (parse work) |
| S1: 9 `<html>` of 64 new names reached in head (document reparse), at the edge (1.8 KiB) | — | 0.52 / 0.57 ms | 23 596 | parsed |
| S1, the same in select to 16 KiB, both parses | — | 0.64 / 0.67 ms | 27 309 | declined (parse work) |
| S1 control: `<body><template>`, 68 `<html>` of 64 new names, ignored in both parses | — | 1.91 / 2.01 ms | 184 | parsed |
| S2: `<html>` and `<body>` merges alternated, at the edge | — | 0.66 / 0.71 ms | 22 157 | parsed |
| S2, the same to 16 KiB | — | 0.78 / 0.84 ms | 27 319 | declined (parse work) |
| S3: 56 `<html>` of 64 held names, then 12 Noah's Ark tags (with 18, admitted at 4.1 ms when an attribute cost one unit) | — | 3.01 / 3.17 ms | 23 909 | parsed |
| S3: 64 `<html>` of 64 held names, then 11 Noah's Ark tags | — | 3.14 / 3.33 ms | 24 631 | parsed, reparse declined |
| S3: `<html>` of 256 new names, then 74 `<html>` of held names | — | 3.12 / 3.28 ms | 24 471 | parsed |
| S4: 82 `<html>` of 64 names the root holds (16 KiB) | — | 2.93 / 3.08 ms | 21 504 | parsed |
| S4: `x`, then 82 `<body>` of 64 held names, ignored by the fragment parse | — | 2.52 / 2.62 ms | 10 777 | parsed (243 ns per unit) |
| S5: `<body>`, 70 `<p>` of 64 fresh names (16 KiB) | — | 2.06 / 2.18 ms | 17 995 | parsed |
| S5: 46 `<p>` of 64 fresh names `=1` (16 KiB) | — | 0.90 / 0.97 ms | 6 181 | parsed (157 ns per unit) |
| S5: `<body>`, 21 `<i>` of 64 fresh names `=1` | — | 1.28 / 1.38 ms | 24 604 | parsed, reparse declined |
| S6: `<b>`, 200 `<i>`, `<div>`, 256 `</b>` | — | 1.08 / 1.11 ms | 22 644 | parsed |
| S6: the same after `<body>` (8 KiB form) | — | 1.25 / 1.25 ms | 24 596 | parsed, reparse declined |
| S7: 22 x (`<a>` of 49 attributes, 8 `<div>`), residual `<a>` clones | — | 1.63 / 1.71 ms | 23 961 | parsed |
| S7: 23 such groups | — | 1.71 / 1.79 ms | 25 036 | declined (parse work) |
| S8: 30 Noah's Ark tags, `<body>`, `&CounterClockwiseContourIntegra` to 16 KiB | — | 3.36 / 3.43 ms | 24 272 | parsed |
| S8: 15 Noah's Ark tags, the same tail | — | 1.74 / 1.77 ms | 8 601 | parsed (205 ns per unit) |
| S8: 71 held-name `<html>`, `<body>`, NUL to 16 KiB | — | 2.83 / 2.98 ms | 24 577 | parsed, reparse declined |
| S9: `<body>`, 82 held-name `<html>`, 35 `x<p>` run out, CR LF to 16 KiB | — | 2.95 / 3.05 ms | 21 912 | parsed |
| S9: 31 Noah's Ark tags, 73 `x<p>` run out on a last `x`, NUL to 16 KiB | — | 3.32 / 3.45 ms | 24 577 | declined (parse work) |
| ignored: `<head>` of 64 fresh names in body, to 16 KiB | — | 1.03 / 1.11 ms | 75 | parsed |
| mix: 12 KiB of the S4 `x<body>` view, then the 15-tag S8 view to the budget's edge | — | 3.44 / 3.61 ms | 21 518 | parsed |

The costliest view the search found per family of the B10 design's shapes,
median of 15 in ms, admitted and declined: at `a2c8bf3`, B10's charges
(`reports/.../B10/timing-r3c-worst-case-search.txt`), and with B10b's gate
charge and name-table caps, the larger of two runs at 44b149f and 691e83d
(`reports/.../B10b/timing-search-a19*.txt`, 1-minute load 3-5 and 20-30):

| Family | B10: admitted | B10: declined | B10b: admitted | B10b: declined |
|---|---|---|---|---|
| S1, other routes to the root merge | 0.55 | 0.66 | 0.51 | 0.64 |
| S1 control, `<html>` in `<template>` (ignored) | 1.97 | 1.61 | 2.22 | 1.58 |
| S2, root and body merges alternated | 0.70 | 0.76 | 0.75 | 0.79 |
| S3, a root merge, then another family | 3.17 | 3.29 | 2.61 | 2.64 |
| S4, names the element already holds | 3.07 | none | 2.62 | 2.70 |
| S5, fresh names on ordinary elements | 2.20 | 1.40 | 2.22 | 2.18 |
| S6, a long formatting list, then adoption agencies | 1.12 | 1.25 | 1.17 | 1.33 |
| S7, residual `<a>` clones | 1.70 | 1.71 | 2.54 | 2.64 |
| S8, the reparse crossing the budget, then a tail | **3.45** | 2.91 | 3.11 | **3.27** |
| S9, each family run out, then a tail | 3.08 | **3.46** | 2.79 | **3.27** |
| tags the tree builder ignores | 2.04 | none | 2.72 | none |
| mixes of two families (A1.8) | **3.64** | 2.95 | 2.85 | 2.90 |
| the R3c-2 mix: ignored-tag filler, then formatting tags | 4.11 (found by the review) | — | none | 2.81 |
| ignored-tag filler first, then each dense family | not searched | | 2.67 | 2.88 |
| the name-table cap filled first, then each dense family | not searched | | 2.86 | 3.08 |

The costliest call measured is about **3.3 ms**, the document reparse
included (min / median of 15, 1-minute load 3-5): 29 Noah's Ark tags of 62
attributes, `<body>` and a tag-free character-reference tail to 16 KiB (S8,
3.25 / 3.27 ms), and the same tags run out on `x<p>` before a NUL tail (S9,
3.26 / 3.27 ms), with misnested `<a>` before the same tails close behind
(3.07-3.11 ms). The second run's costliest were Noah's Ark before a
tokenizer-error flood (3.15 ms) and the name-table filler before S9
(3.08 ms). Before B10b the costliest was about 4.2 ms, for a mix the B10
review found (round 3c, R3c-2) and the search missed: about 11 KiB of `<head>`
tags of 64 two-letter names, which the tree builder ignores in body, put first
so that both parses tokenize them before the budget runs out, then 20
formatting tags of 62 short attributes and a `<div>` tail, admitted at 22 943
units in 3.95 / 4.11 ms. The gate now charges every tag token for its
attributes, so that filler alone spends about 14 500 units over the two
parses, and the mix is declined in the reparse. That is the result of the
fix-round-3 design's search repeated against the production detector
(`xss_detector_worst_case_search`, 4 368 candidates, 806 mixes and 48 filled
views): every reconstruction pop with 16-64 formatting tags of 1-63
attributes, misnested `<a>` and nested `<nobr>`, Noah's Ark alone, with an
error flood, rebuilt after `</div>` or walked by `</b>`, twelve-name pools,
attributes gathered on the root or body element (R3-1), the R3-3 tail, the B10
design's shapes S1 to S9 (every route to the root merge, held-name repeats,
fresh-name floods, long formatting lists before adoption agencies, residual
`<a>` clones, a reparse that crosses the budget, each family run out before
each tail), tags the tree builder ignores, each with and without `<body>` and
in the 8 KiB header form, 2 000 random heavy views, a mix stage that pairs the
families with the most ns per unit with those that spend the most units per
byte, at every sixteenth of the view (B10 design, Addendum 1, A1.8), and a
filler stage that puts ignored tags, or ignored tags of uncommon names up to
the name-table limit below, before each dense family to the budget's edge
(B10b design, section 7.3). The figure this document uses for one detector
call is **about 4 ms**.

**The parser's shared name table.** The HTML parser keeps uncommon element
and attribute names in one table that every parse in the process shares. Its
bucket index is keyed per process (the engine builds a patched copy of the
table, kept under `vendor/`), and the updates one detector call
makes to the table are counted and capped as they happen: at most 2 560, at
most 1 024 on any one name, over both parses together. A view past either is
declined, degraded and counted under `limit="input_cap"`, like the other parse
caps. Calls running at once still share the table, so each may take a little
longer. Measured on a 12-core host at low load (B10b design, Addendum 1,
A1.3): at most 0.74 ms more per call with 8 calls at once and 1.76 ms with
12. Computed: with N calls at once, each may take up to about
0.5 + (N - 1) x 0.17 ms longer than the figures above, more on hosts with
slower transfers between cores. Ordinary pages that repeat uncommon names pay
part of this too. (B10b design, Addendum 1.)

The computed ceiling of one call is the budget times the costliest unit, plus
the one token that crosses the budget, plus the tokenizer work the meter never
sees. Every tag token is charged at the gate for its attributes and their
values, the tags the tree builder ignores and end tags included, so what stays
uncharged is the tokenizer's run to the next tag after the budget is spent:
the gate can stop the tokenizer only at a tag, and every other token is
dropped but still tokenized (B10 review R3-3). With the costliest charged unit
at about 148 ns the budget comes to about 3.6 ms; the crossing token adds at
most about 0.1 ms, and the tag-free run at most about 1 ms, once per call,
for a view of NUL or character references to 16 KiB. That comes to about 4.7
ms computed, against 3.3 ms measured, and the figure this document uses is
about 4 ms. The search prints each row's units and ns per unit and flags a
family whose admitted views over a quarter of the budget cost more than 148 ns
per unit; the rows it flags in the two runs are views that end in such a
run (a Noah's Ark prefix, or fresh names on `<p>`, before a
character-reference tail: 150 and 161 ns per unit at 7 556 and 7 945 units),
ignored tags of 64 fresh names with 1-byte values (157 ns per unit at 6 175
units), and `<html>` in `<template>`, ignored by both parses, whose median was
disturbed (2.19 / 2.81 ms, 159 ns per unit at 17 592 units; 126 ns per unit
by its minimum). A request
admits at most
`max_html_parse_attempts_per_request` parses (6), of which the header phase may
take `max_header_html_parse_attempts` (3), all inside the Lane 2 deadline
(§2.1). A declined view, by the pre-scan or by the budget, is counted under
`lane2_detector{limit="input_cap"}` like the byte cap, and, unlike the other
detectors' input caps, it degrades the request (B10 review F3): the JS token
detector only classifies the contexts this detector extracts, so a declined
view has no Lane 2 XSS coverage at all, and padding a browser never renders
(tags in a comment or an attribute value) is enough to cause it. Lane 1's XSS
rules still read the view. A page fragment of more than 256 start tags is left
to Lane 1's XSS rules, as a fragment over 16 KiB always was; links no longer
pay for Noah's Ark comparisons, so the element cap is the only limit they
meet.

The walk over the parsed tree is O(nodes). Until the audit-V1 fix the comment on
the byte cap called the whole detector O(n); it was not. The tree builder was
O(n x depth) as above, and the walk that skips `<template>` contents climbed
every element's ancestor chain, so a 16 KiB view of 3 275 nested `<div>` ending
in `<template>` cost 5.4 million steps on top of the parse. The walk now carries
an "inside a template" count down one pre-order traversal, and a unit test
counts its steps (`nested_div_work_is_declined_and_the_walk_is_linear`).

`SHELL_MAX_NESTING_DEPTH` is not a performance cap: exceeding it declines the
parse *before* `brush-parser` is called, because the lexer's stack overflow
would `abort()` the process — uncatchable, and therefore a remote crash. It is
a safety limit wearing a budget's clothes.

**Decode loops.** `MAX_DECODE_PASSES = 5` (`checks/mod.rs:189`) on the Lane 1
path: after five passes the value is inspected **with a residual encoded layer
still present**, an acknowledged bypass window
(`checks/mod.rs:183-188`). Lane 2 uses the tighter, configurable
`max_decode_rounds = 3`, which since `v0.2.146` sets `degraded` when it stops the
chain with a distinct decode still available (§2.1) — the Lane 1 loop does not,
and cannot without a degradation channel (§8).

### 1.4 Header inspection coverage

`SCANNED_HEADERS` (`crates/waf-engine/src/checks/mod.rs:206-214`) is a
seven-name allowlist: `user-agent`, `referer`, `x-forwarded-for`, `x-real-ip`,
`x-original-url`, `x-forwarded-host`, `forwarded`. Every other request header is
never examined by the Lane 1 target collector. This is a permanent coverage
boundary, not a threshold that can be exceeded — worth knowing because it is
invisible in the metrics.

The **sensitive-data check does not share that allowlist.** It scans every
request header, because the whole point of it is noticing credential material
wherever it travels and an exfiltration header is not going to be named
`user-agent`. Its bounds are its own, hardcoded in
`crates/waf-engine/src/checks/sensitive.rs`, and none of them is configurable:

| Bound | Value | What it limits |
|---|---|---|
| `MAX_HEADERS_SCANNED` | 64 | Header names inspected per request |
| `MAX_HEADER_VALUE_BYTES` | 16 KiB | One header value; a larger one is **skipped**, not truncated |
| `MAX_HEADER_SCAN_BYTES` | 64 KiB | All header bytes inspected per request |
| `MAX_DECODE_DEPTH` | 3 | Decode layers unwrapped below the field as it arrived |
| `MAX_DERIVED_VIEWS` | 48 | Decoded texts produced per request, across every field |
| `MAX_DERIVED_VIEWS_PER_FIELD` | 12 | Decoded texts one field may produce |
| `MAX_DERIVED_BYTES` | 128 KiB | Decoded bytes produced per request |
| `MAX_BASE64_CANDIDATES_PER_TEXT` | 4 | Base64-shaped tokens decoded per text |
| `MAX_BODY_DECODE_BYTES` | 8 KiB | Body preview size at or below which the body is decoded at all |

Header names are walked in sorted order, so which values the first three bounds
cut is deterministic rather than a function of `HashMap` iteration order. Two of
these are coverage boundaries rather than thresholds, in the §1.4 sense: a
percent/entity/base64 wrapping deeper than three layers is not unwrapped, and a
body preview over 8 KiB is scanned raw only (its cost tracks upload size, which
is the term §2.2 exists to keep off a single-threaded proxy). Neither is
counted; both are permanent.

The three decoders are all **non-expanding** — percent-decoding turns 3 bytes
into 1, an entity 4+ into 1, base64 4 into 3 — so no depth here can produce a
decompression bomb. What grows with depth is the branch count, and that is what
`MAX_DERIVED_VIEWS` and `MAX_DERIVED_BYTES` bound.

Like every request-level budget in this document, the decode budget is
exhaustible by padding: enough decode-rich junk fields will spend it before a
later field is reached, and sorted header order means an attacker can choose to
sort first. `MAX_DERIVED_VIEWS_PER_FIELD` raises that from one padding field to
four but does not close it. What it cannot do is hide a plaintext payload — **the
raw scan of every field runs before any decoding and is never charged against
this budget**, so an exhausted budget costs decode coverage only.

---

## 2. The configurable budgets

### 2.1 The Lane 2 work budget

`[content_security.budget]` in `configs/default.toml:693-704`, enforced in
`crates/waf-engine/src/checks/content_security/budget.rs`.

| Key | Default | Bounds |
|---|---|---|
| `max_fields_per_phase` | 64 | fields inspected per header/body phase |
| `max_views_per_field` | 12 | normalised views per field |
| `max_ast_attempts_per_request` | 6 | SQL AST parses |
| `max_ast_input_bytes_total` | 262 144 | total bytes handed to the AST parser |
| `max_html_parse_attempts_per_request` | 6 | HTML5 fragment parses |
| `max_html_parse_input_bytes_total` | 262 144 | total bytes handed to the HTML parser |
| `max_tokens_per_view` | 512 | tokens per view |
| `max_preprocess_output_bytes_total` | 524 288 | **total normalised bytes per request** |
| `max_field_input_bytes` | 16 384 | per field, checked before any decode/alloc |
| `max_decode_rounds` | 3 | decode passes |
| `max_header_field_input_bytes` | 8 192 | per field in the header scope (path, query, cookie, headers) |
| `max_header_ast_attempts` | 3 | the header phase's share of `max_ast_attempts_per_request` |
| `max_header_html_parse_attempts` | 3 | the header phase's share of `max_html_parse_attempts_per_request` |
| `lane2_deadline_ms` | 5 | Lane 2 time per request, summed over every phase |
| `lane2_header_deadline_ms` | 2 | the header phase's share of `lane2_deadline_ms` (at most it) |

Exceed behaviour is **degrade** for all fifteen keys: the unit of work is
skipped and `SemanticVerdict::degraded` is set. Crucially, exhaustion does
**not** retract signals already found — the comment at `budget.rs:38-45`
explains why: letting exhaustion clear the verdict would hand an attacker a
one-request kill switch.

Ten of the fifteen degrade through the budget's own `try_take_*` accounting
(`budget.rs:374-478`). The three header-scope keys are not separate counters:
while the header phase runs, `try_admit_field_input`, `try_take_ast_attempt` and
`try_take_html_parse_attempt` apply the lower of the header cap and the
request-wide cap, so the header fields can no longer buy the request's whole
budget before the body is read. A header cap set above the request-wide one
changes nothing, and a `WARN` names it when the config is loaded (B10 review
F5). The deadline and its header slice are checked by the subsystem itself
(below). The
other three — `max_views_per_field`,
`max_tokens_per_view` and `max_decode_rounds` — are enforced inside the
preprocessor's loops, because the unit they bound (a field, a view, a decode
round) is not visible to the per-request budget state; they report through
`ContentInspectionState::record_view_cap_miss` / `record_token_cap_miss` /
`record_decode_round_miss` (`budget.rs:316`, `budget.rs:325`, `budget.rs:345`)
instead. Until `v0.2.91` the first two reported nothing at all; the third
reported nothing until `v0.2.146`, and hitting any of them narrowed what the
lane looked at with no flag and no counter.

All three report **work the budget refused**, which is the standard the other
seven already hold — a refused AST parse is degradation whether or not that
parse would have found anything. What none of them reports is a cap that merely
*equals* the demand:

* `max_views_per_field` degrades when it refuses a decode round already proved
  distinct from the round before it (`preprocess.rs:1224`), a transform child
  already decoded and in hand (`preprocess.rs:1321`, `preprocess.rs:551`), or a
  pending transform text it will not let the preprocessor scan
  (`preprocess.rs:1308`). It does **not** degrade a field that produced exactly
  `max_views_per_field` views and had nothing further to offer. The unit test
  `the_view_cap_flag_turns_on_exactly_where_the_cap_starts_costing_views` pins
  that boundary from both sides on one field: 16 wanted, cap 17 and cap 16
  clean, cap 15 and cap 12 degraded.
* `max_tokens_per_view` degrades when a view's normalised walk stopped with
  tokens still unread (`preprocess.rs:947`). It does **not** degrade when the
  whole-view byte ceiling (§1.3, `MAX_NORMALISED_VIEW_BYTES`) stopped the walk
  first: that is a separate limit with a separate exceed behaviour, and billing
  the token cap for its cut would flag requests the budget never narrowed.
* `max_decode_rounds` degrades when the URL-decode chain runs out of rounds with
  a further **distinct** decode still available (`preprocess.rs:1220`). It does
  **not** degrade a field whose encoding simply ran out inside the cap, which is
  the overwhelmingly common case: marking that would make `degraded` a constant
  for any URL-encoded query. Both sides are pinned by
  `the_decode_round_flag_turns_on_exactly_where_the_cap_starts_costing_rounds`
  on one payload: four layers wanted, caps 5 and 4 clean, caps 3 and 1 degraded.

A note on how the first of those nearly went wrong, because the shape recurs.
The rule was first written as "only report a view you can see being thrown
away", which reads as restraint and was a silent false negative: the cap fills
on a **successful** push, and every remaining transform text then disappears
down the not-reported arm without any one view visibly being turned away. A
field losing four of its sixteen views reported nothing. "I could not prove the
loss" is not the same claim as "there was no loss", and only one of them is safe
to encode as `degraded = false`.

**`max_list_items` is gone.** Up to `v0.2.121` the table above carried an
eleventh row for it: parsed, validated non-zero, compiled into `Budget`, and read
by nothing. The key was deleted rather than wired up. The only limit it could
plausibly have driven is the structured extractor's `MAX_VALUE_NODES = 256`
(`struct_extract.rs:108`), and that bounds nodes visited while walking a single
GraphQL argument value — not list items, and nothing in the JSON or XML paths
consults it. Adopting the key's 1 024 there would have quadrupled the worst-case
walk on attacker-supplied input to make a name come true, with no evidence of
anything gained. A config file still carrying `max_list_items` continues to load;
the key is ignored, which is what it always was.

**`max_decode_rounds` was the last key that narrowed silently**, and until
`v0.2.146` this section carried the open question of whether it should. The
argument for leaving it quiet was that rounds 0..3 are still inspected, so
exhausting the cap costs a residual encoded layer rather than the field — a
weaker inspection rather than an absent one, which is the same argument §8 makes
for Lane 1's `MAX_DECODE_PASSES`.

That argument does not survive a payload. `?q=` carrying
`1' UNION SELECT NULL,NULL--` percent-encoded byte-by-byte and then wrapped
three more times, driven through preprocess → detectors → score with the shipped
`sql_injection` weights:

| encoding layers | rounds = 1 | rounds = 2 | rounds = 3 | rounds = 4 |
|---|---|---|---|---|
| 1 | 82 Block | 82 Block | 82 Block | 82 Block |
| 2 | **0 None** | 82 Block | 82 Block | 82 Block |
| 3 | **0 None** | **0 None** | 82 Block | 82 Block |
| 4 | **0 None** | **0 None** | **0 None** | 82 Block |

At the shipped `max_decode_rounds = 3`, the four-layer payload scores **zero**,
because every view the field produces is still entirely percent-encoded. Nothing
is weakly inspected — the payload is not inspected at all, and the verdict came
back with `degraded = false`, which is the exact claim the two caps closed in
`v0.2.91` were wired up to stop the lane being able to make. The distinction
between "residual layer" and "missing field" is one an attacker chooses: fully
encoding every byte makes the residual layer opaque.

So it degrades now, on the same terms as the other two loop-enforced caps, and
counts through `lane2_budget{limit="decode_rounds"}`. The same table re-measured
after the change is identical in every score and recommendation — no request
that was detected stopped being detected — with `degraded` flipping to true in
exactly the six cells above where the payload was lost. Raising the default is a
separate decision with a real cost (a fourth round is a fourth normalise pass on
every encoded field), and the flag is what makes it answerable from traffic
rather than from taste.

§8's argument for Lane 1's `MAX_DECODE_PASSES = 5` is untouched by this and
remains as stated there: Lane 1 has no `degraded` channel to report through.

`max_preprocess_output_bytes_total = 512 KiB` is the de-facto cap on Lane 2's
regex work per request. It is the primary Lane 2 knob if the WAF is CPU-bound —
but on a large body it is not the term that dominates; §2.2 is.

**The Lane 2 deadline is the backstop for everything the counts above miss.**
Each count bounds one kind of work; none bounds their product, and the audit's
V1 request showed what that costs: seven 16 KiB headers of nested `<div>` took
150 ms in the header phase (230 ms ending in `<template>`), all of it Lane 2,
on one Pingora worker. `lane2_deadline_ms` is wall-clock time, measured only
while Lane 2 runs and summed over the header phase and every body window. It is
checked before each view and before each detector. A detector call that is
already running is never cut short; a request's Lane 2 time is bounded by the
deadline plus one detector call per phase (the header phase, and the body window
in which the deadline passes), about 4 ms each at the defaults: the XSS DOM
detector's parse-work budget bounds its costliest call, the document reparse
and the tokenizer work the meter never sees included, measured up to 3.3 ms
(§1.3); with N detector calls running at once, each may take up to about
0.5 + (N - 1) x 0.17 ms longer (§1.3, the parser's shared name table). When
it passes, the request's remaining Lane 2 work is skipped, the request is marked
`degraded`, and signals already found stand. In every phase Lane 1 runs before
Lane 2 and CRS (phase 13) after it, and the deadline skips neither, so they
still decide, in `log_only` and in `enforce` alike. The expiry is counted under
`prxwaf_budget_events_total{subsystem="lane2_budget", limit="deadline_ms"}`,
once per request, besides `prxwaf_degraded_requests_total`, and logged at
`WARN`, at most once every 30 seconds per process, with the host, path and
scope of the request that tripped it and the number of expiries since the
process started. Lane 2 stays on the request's worker thread; moving it to a
blocking pool would trade a bounded stall for a queue and is not done.

**The header phase has a slice of its own.** `lane2_header_deadline_ms` (2 of
the 5 ms) is where the header phase stops; the body windows keep the rest of
`lane2_deadline_ms`, minus what the header phase spent. Without it, header
fields of the costliest admitted markup could spend the whole deadline before
the body was read and leave a body payload with no Lane 2 inspection, without
the body itself doing anything unusual (B10 review F2). The slice is checked
between calls, like the deadline, so one header call can run past it, even
past the whole deadline; the header phase is therefore charged at most its
slice against the request, all its charges together (B10 fix rounds 2 and 3),
and the body windows keep at least `lane2_deadline_ms` minus the slice, 3 ms by
default. That leaves the bound above: the deadline plus one detector call per
phase, at most about 5 + 2 x 4 = 13 ms at the defaults, plus
2 x (0.5 + (N - 1) x 0.17) ms with N detector calls running at once. A
header-phase expiry
degrades the request, counts under `limit="header_deadline_ms"` and has its own
throttled `WARN`; the request-wide expiry is still counted once, under
`deadline_ms`, if the body then runs out too. Setting the slice equal to
`lane2_deadline_ms` turns it off.

**Residual R12: a deadline expiry never refuses.** In `enforce` mode an expiry
is a request Lane 2 could not finish, and so could not block; it is degraded,
counted and logged, and Lane 1 and CRS still decide it, but nothing refuses it
for the expiry alone. Whether a host in `enforce` mode should refuse a request
whose Lane 2 deadline expired (and with which status) is an owner decision,
recorded as a follow-up; until then `deadline_ms` in `enforce` mode is the
number to alert on.

Measured on the audit's inputs, release build, median of 15, header phase
through a real `WafEngine` with the shipped config and CRS
(`tests/lane2_html_cost_timing.rs`; the machine was under load, so read the
columns against each other rather than as absolutes):

| Input | Engine, before | Engine, after | Lane 2 off | Lane 1 alone |
|---|---|---|---|---|
| typical browser request | 0.19 ms | 0.19 ms | 0.16 ms | 0.07 ms |
| 7 x 16 KiB plain text | 39 ms | 39 ms | 38 ms | 35 ms |
| 7 x 16 KiB nested `<div>` | 149 ms | 55 ms | 54 ms | 41 ms |
| 7 x 16 KiB nested `<div>` + `<template>` | 226 ms | 54 ms | 54 ms | 40 ms |
| 7 x 7 KiB nested `<div>` + `<template>` | 55 ms | 24 ms | 24 ms | 18 ms |
| 7 x 256-tag adoption-agency markup | 15 ms | 10 ms | 6 ms | 5 ms |

Since fix round 3 (the same harness, median of 15, on a less loaded host): the
256-tag adoption-agency markup is declined by the parse-work budget, 7.1 ms
against 5.0 ms with Lane 2 off; seven 7.9 KiB headers of review round 2's R2-1
reconstruction markup cost 19.9 ms against 17.8 ms with Lane 2 off, where one
such view took about 49 ms at 12cd704, both parses included.

Lane 2's share of these requests is now at most a few milliseconds. What
remains is Lane 1's regex work on 112 KiB of header text (§2.2 describes the
same term for bodies) and CRS, neither of which this budget governs.

### 2.2 Request bodies and Lane 1 — 1 MiB of data, then refuse

Lane 1 (the four frozen detectors, `SQLi` / XSS / RCE / traversal) and the CRS
read a request body window by window (§1.2). Two keys bound what that costs,
and a third bounds what Lane 1 reads raw of file content:

| Key | Default | Applies to | Exceed behaviour |
|---|---|---|---|
| `[content_security.body] max_data_bytes` | **1048576** (1 MiB; `0` = no limit below the 10 MiB ceiling, otherwise at least 65536) | data bytes per request: multipart file payloads and `opaque_types` bodies excluded | **reject** — `413`, rule `BODY-LIMIT-001`, before the window that passes it is scanned (or, with `over_data_limit = "allow"`, Lane 1 stops at the limit and the request is `degraded`) |
| `[content_security.lane1] deadline_ms` + `deadline_ms_per_mib` | **50** ms + **240** ms per MiB | Lane 1 CPU time per request | **reject** — `403`, rule `LANE1-002` |
| `[content_security.lane1] max_body_bytes` | **65536** (`0` = unlimited) | the raw copies of an opaque body and of a multipart body | **degrade** — those copies contribute no target; counted, WARNed, and the verdict is marked `degraded` |

The keys are compiled in `crates/waf-engine/src/checks/content_security/config.rs`
and enforced by `crates/waf-engine/src/checks/body_policy.rs`, which counts each
window once the structured-body scanner (§1.3) has read it and tells the Lane 1
target collector (`Lane1Targets::collect`, `crates/waf-engine/src/checks/mod.rs`)
what it may read of it. The serialized defaults live in
`crates/waf-common/src/content_security_config.rs`, so a config that omits a key
and one that spells it out behave identically.

#### The data limit — every byte up to 1 MiB, then refuse

A body is classed once, at its first window that brings bytes:

| Class | When | Counted | What Lane 1 reads in each window |
|---|---|---|---|
| `parsed` | the body opens a JSON or XML document (by its type or sniffed), or is `application/x-www-form-urlencoded` | every byte | the raw copies (`body`, `body(decoded)`, `body(decoded-recursive)`, `body(json-unescaped)`, `body(transcoded*)`) and the members copy (`body(json-members)` / `body(xml-members)`) |
| `multipart` | `multipart/*` with a declared boundary | every byte except file-part payloads | `body(multipart-members)`: the window's fields as `name=value&...`, and `body(multipart-members-json-unescaped)` when a field holds a backslash escape (§2.4), plus the raw copies while the **whole** body is within `max_body_bytes` |
| `text` | any other type not on `opaque_types` (a `+json` or `+xml` subtype never is), or none on a `POST`, or none on another method when the first window holds no NUL byte | every byte | the raw copies |
| `opaque` | a type on `opaque_types`, or no (or an empty) `Content-Type` on a request other than a `POST` with a NUL byte in the first window, and the body does not open a JSON or XML document | none | the raw copies when the whole body is within `max_body_bytes`; otherwise nothing, counted and `degraded` |

A `multipart` body whose `Content-Type` also names an XML type, which is read
as XML beside its envelope (§1.3), is data in every byte, file-part payloads
included, and Lane 1 reads its raw copies in every window, as for an XML body,
besides `body(multipart-members)`.

`opaque_types` defaults to `application/octet-stream`, `image/*`, `audio/*`,
`video/*`, `font/*`, `application/pdf`, the archive and compression types,
`application/wasm`, and the binary RPC framings `application/grpc`,
`application/grpc+*`, `application/grpc-web*` and `application/x-protobuf`.
Entries are `type/subtype`, `type/*`, or `type/prefix*`, which matches the
prefix itself and every subtype that starts with it. A subtype with a `+json`
or `+xml` structured-syntax suffix is data and matches no entry, the
operator's included: `application/grpc+json` and `application/grpc-web+json`
are gRPC's JSON codec, read and counted as `text`, and `image/svg+xml` is XML
data, not matched by `image/*`. A body that opens a JSON
or XML document is never opaque, whatever its `Content-Type` says, and one
whose first window leaves that open (nothing but whitespace yet) is counted as
`text`.

A body with no `Content-Type`, or an empty one, is classed by its method and
its bytes. An untyped `POST` is `text` whatever it holds: Rack (a `POST` with
no media type) and WebOb (a `POST` without a `Content-Type`) parse it as a
form. The method is the request line's, which is the one Rack checks under a
method override. On any other method the body is sniffed: when its first
window holds a NUL byte and it opens no JSON or XML document, it is binary
content and opaque, as if it were sent as `application/octet-stream`. A NUL
in a later window changes nothing, since the class is fixed at the first one,
and a JSON document with a NUL inside a string value is still `parsed`. A body
typed as text, a form, JSON, XML or multipart is never sniffed into `opaque`,
whatever bytes it holds. The CRS reads an opaque body in every window, but
only through its 13 rules that read `REQUEST_BODY`, none of them an SQLi, XSS,
RCE or LFI rule; its form parser runs only for an explicit
`application/x-www-form-urlencoded`.

**Accepted false-positive risk: untyped binary `POST`s.** A binary upload
sent as a `POST` without a `Content-Type` is `text`: over 64 KiB, Lane 1 reads
it in every window, where its bytes can match a detector, and over
`max_data_bytes` it is refused with 413. Before the data limit, Lane 1
skipped such a body past 64 KiB. The same body sent as a `PUT`, or with any
`opaque_types` type, is opaque. Clients should send a `Content-Type`
(`application/octet-stream` at least) with binary uploads.

**Text encodings.** A UTF-16 or UTF-32 body is decoded for Lane 1 in the
forms its first window decides, the first as `body(transcoded)` and each other
one as `body(transcoded-utf-16le)`, `-utf-16be`, `-utf-32le` or `-utf-32be`.
Each form also gets the copies the raw body gets, under its label with
`-decoded` (URL-decoded once), `-decoded-recursive` and `-json-unescaped` (of
the decoded-once copy for an urlencoded form), as an origin that decodes the
text and then the form or the JSON reads it. Every later window is decoded in
those forms on the code-unit grid of the body's start, whatever its own first
bytes show and whatever offset it starts at.

**The `charset` declaration.** One rule reads the `Content-Type` of a whole
body, of a multipart request and of a part, by positive match; the first row
that matches decides:

| Value | Read as | Label |
|---|---|---|
| a byte outside printable ASCII other than a tab (`charſet`, a Latin-1 byte, a control byte) | refused | `not_printable` |
| the word `charset`, in any case, more or fewer times than the RFC 9110 parameters named `charset` (`charset*=`, `charset*0=`, a `charset` inside a quoted value, `xcharset=`, the word in a boundary) | refused | `mentions` |
| two `charset` parameters | refused | `several` |
| no media type before the first `;` | refused | `no_media_type` |
| a backslash in the parameter's raw value | refused | `escaped` |
| no `charset`, or an empty one (`charset=`, `charset=""`) | undeclared | |
| a name, unquoted once (double or single quotes), trimmed and lowercased, in the ASCII-compatible table (§1.3, with `binary`) | bytes | |
| a name whose every byte is a letter, a digit, `-`, `_` or `.`, in the UTF-16 and UTF-32 table, matched on its letters and digits | UTF-16 or UTF-32 | |
| any other name, a space, a tab or any other byte inside the name included | refused | `unknown` |

A single-quoted value is unquoted like a double-quoted one, as CRS-920480
reads it: `'utf-8'` is bytes and `'utf-16le'` is UTF-16LE. An origin that
keeps the quotes sees an unknown name and falls back to its ASCII-compatible
default, which the raw copy covers. No suffix is stripped and a quote on one
side only is kept, so `"utf-16le:2024"`, `'utf-8` and `utf8mb4` are unknown.
The UTF-16 and UTF-32 table holds
the UTF-16 and UTF-32 names on the table, matched on their letters and digits
when the name holds no byte but letters, digits, `-`, `_` and `.`; a space, a
tab or any other byte inside a name is refused (`unknown`), since Jetty and
Undertow end an unquoted value at a space and read the name before it
(`utf-16 le` is `utf-16`, big-endian, to them). No family ends a value at
`-`, `_` or `.`. A name joins the ASCII-compatible table only if its bytes are
letters, digits, `-`, `_`, `.` or `:` and every prefix before a `:` is
ASCII-compatible or unknown to every origin (Python's `multipart` and
Werkzeug end a value at `:`), and the UTF-16 and UTF-32 table only if its
bytes are letters, digits, `-`, `_` or `.`. Each name has the byte order it
fixes when every origin that accepts it reads it in one (`utf-16le`,
`UnicodeLittleUnmarked`, `utf_16_le`), and none when they differ: a bare `utf-16` is little-endian to
ASP.NET Core, Python on x86 and `TextDecoder` and big-endian to Java without a
mark, `unicode` is big-endian to Java and little-endian to .NET, `ucs-2` names
no order in its standard.

**The forms.** A body is read in one order only when its `charset` fixes it
and a byte-order mark, if there is one, agrees. Otherwise it is read in the
mark's form, which `TextDecoder` and .NET's `StreamReader` read, and in both
orders of the width its `charset` names, routed as JSON or XML or not: Java's
`String` readers decode a bare `utf-16` JSON body big-endian without looking
at it, ASP.NET Core little-endian. A mark against the order the `charset`
fixes is read in both forms too (Java's `UTF-16LE` and Python's `utf-16-le`
read the declared order and the mark as a character). Without a UTF-16 or
UTF-32 `charset` the mark decides; with no mark either, the zero-byte pattern,
which the sender steers (CJK text shows the other order's pattern), names the
width, read in both orders, or in the order it shows when the body is routed
as JSON or XML, as its scanner holds it. A mark or a pattern adds forms and
never removes one the `charset` implies, and a pattern is not consulted under
a UTF-16 or UTF-32 name. Three forms is the most: the mark's and both orders
of the width named, and more than two needs a mark of the other width. The
JSON and XML scanner keeps one order (one document is lexed once), and a
routed body whose mark contradicts the order its `charset` fixes is
uninspectable (`charset`), refused as `BODY-200002` on CRS hosts (§1.3).

**The charset floor.** A request whose declaration is refused is refused on
every host that reads bodies, Lane-1-only hosts included, after the CRS, so a
request the CRS refuses first (CRS-920470 for a parameter it does not allow,
for example) keeps the CRS's attribution. A multipart request is refused as
`BODY-200003` (`part_charset`) instead, as a part is (§1.3); on a host
without the CRS the floor also refuses every other strict multipart error a
CRS host refuses (§1.3), through the same decision, with the same record at
the same window. Every request the floor refuses is already refused by the
CRS on a default CRS host, except quote shapes that CRS-920480 reads past: a
quote on one side only (`'utf-8`) and a quote inside quotes
(`charset=""utf-16le`, `charset="'utf-16le'"`, `charset='"utf-16le"'`), with
any name inside. CRS-920470, 920480 and 920530 admit these and the floor
refuses them as `unknown`; the floor is the stricter side, and no client sends
them. On a CRS-only
host, where only the JSON and XML scanner reads a body as text and in one
order, a UTF-16 or UTF-32 `charset` is refused as `uncovered` unless the body
is routed as JSON or XML and the `charset` fixes the order: an unrouted body,
or a bare `utf-16` JSON body, which .NET's `Encoding.Unicode` sends, is
refused there and read on every host with a Lane 1 detector.

| | `BODY-CHARSET-001` |
|---|---|
| Rule name | `Request body charset not inspectable` |
| Status | `403` |
| `phase` | `owasp` |
| Detail | `request Content-Type charset cannot be read as an origin may read it (<label>)`, the label from the table above or `uncovered`, never the header value |
| Community report | no |
| Counter | `{subsystem="request_body",limit="charset"}`, once per request |
| WARN | at most one line per 30 s, with a process total, the host and the path |

* **When.** A blocking host refuses the request in the header phase, before a
  body byte is forwarded or a `100-continue` is answered. A `log_only` host
  logs and counts it once, at the first window that brings body bytes, and
  the phase runs on; a body-less request logs nothing. A window in which an
  earlier phase logs a decision of its own returns that decision, and the
  floor logs at the next window. On a `log_only` host a phase that logs a
  window first returns its decision, so a one-window request that another
  rule logs is neither logged nor counted by the floor.
* **No key.** `log_only` is the escape; a name that should be read is added
  to a table, with the origins that accept it and how each reads it.
* **What it does not cover.** An origin configured with a default charset
  that is not ASCII-compatible (Django `DEFAULT_CHARSET`, a servlet's default
  encoding) reads an undeclared body otherwise, and an application that takes
  its charset from elsewhere (a hardcoded one, the query string) is not seen;
  the multipart `_charset_` field is. A `log_only` host reads a refused
  declaration as undeclared. A field after a strict multipart error, on every
  host type, is read as bytes. A floor refusal that another phase logs first,
  in a one-window request, is neither logged nor counted by the floor (§8).
  `uninspectable_body = "allow"` forwards a mark against the order a routed
  `charset` fixes, and, on Lane-1-only hosts too, an XML document's own
  encoding off the XML allowlist (`xml_encoding`) and its entity declarations
  (`xml_entity`); `over_data_limit = "allow"` stops Lane 1 at the limit, so
  later forms go unread. An opaque-typed body over `lane1.max_body_bytes` is
  not read by Lane 1, whatever its charset (R-B58-1). A future origin that
  gives a listed name another meaning, or a JDK-only fixed name (`UnicodeBig`,
  `X-UTF-32BE-BOM`, `UTF-32LE-BOM`) another default, reopens that name.
  Lane-1-only hosts refuse unusual names they did not refuse before
  (`utf8mb4`, `ISO8859_1`, vendor labels), and, as CRS hosts do, every strict
  multipart error, XML that declares an encoding off the XML allowlist
  (`windows-1252`, `Shift_JIS`), UTF-32 or EBCDIC XML, and XML whose DOCTYPE
  has an entity or attribute-list declaration or an external subset. A
  multipart part that an application binds through a typed converter (Spring
  `@RequestPart`, Jersey `@FormDataParam`) is decoded by Jackson or an XML
  parser from its own bytes: a byte-order mark, a zero-byte pattern, an XML
  declaration. The WAF reads a field's mark and declared `charset` but not its
  pattern or XML declaration, and reads a file part's content only as its raw
  bytes. The root part of a `multipart/related` request is read as XML only
  through the whole-body reading of a request whose `Content-Type` names an
  XML type; its XML conditions are not decided inside the envelope. A field
  part's `Content-Transfer-Encoding` (`base64`, which Django
  decodes; `quoted-printable`, which Go decodes) is not decoded. CRS hosts
  refuse it through CRS-922120 at paranoia level 1; Lane-1-only hosts, and CRS
  hosts with that rule off, read it encoded. Rows for these residuals follow
  at release preparation.

A window's counted bytes are its new bytes: the 4 KiB it repeats from the
previous window are not counted twice. The window that takes the request over
the limit is refused before any detector reads it, so Lane 1 and the CRS have
read every byte the origin will receive. A declared `Content-Length` over the
limit is refused in the header phase, before any body byte is forwarded or a
`100-continue` is answered, when the media type alone fixes the class as
`parsed` or `text`, as it does for an untyped `POST`; a chunked body, which
declares no length, and a multipart, opaque-typed or other untyped body, whose
class depends on its bytes, are refused at the window that crosses the limit,
after the bytes before it were forwarded. An upstream retry that replays the
body (§1.2) counts it again from byte 0.

| | `BODY-LIMIT-001` |
|---|---|
| Rule name | `Request body over the inspection limit` |
| Status | `413` |
| `phase` | `owasp` |
| Detail | `content_security.body.max_data_bytes: <n> data bytes over the <limit> byte limit (<class>)`, never body content |
| Community report | no |
| Counter | `{subsystem="request_body",limit="data_limit_reject"}`, once per request |
| WARN | at most one line per 30 s, with a process total, the host and the path |

* **`over_data_limit = "allow"`** is the explicit opt-out: the request is
  forwarded, Lane 1 stops reading its body at the limit, the CRS reads on to
  the 10 MiB ceiling, and the request is counted under
  `{subsystem="request_body",limit="data_limit_forward"}`, WARNed and marked
  `degraded`. The load logs a WARN when it is set.
* **In a `log_only` host** the refusal is logged once as a `LogOnly` decision;
  Lane 1 then stops reading the body and the request is `degraded`, as after
  `LANE1-002`. The rest of the phase that logged it runs on: in the header
  phase Lane 1 still reads the header fields, and from the window that
  crossed the limit the CRS and the custom rules read that window and every
  later one. A decision of theirs in that phase is logged and returned in
  place of the refusal.
* **On every host that reads bodies.** The limit applies whenever any Lane 1
  detector or the CRS is on for the host, CRS-only hosts included.
* **Per host**, `defense_config.max_data_body_bytes` (`0` or at least 65536)
  and `defense_config.over_data_limit` (`refuse` or `allow`) override the two
  keys; each is checked on its own, and an invalid value is logged at ERROR and
  replaced by the global value for that field only. Hosts in TOML and the admin
  API carry them.
* **Sizing it.** `prxwaf_request_body_bytes_total{class}` counts the body bytes
  read per class (`parsed`, `multipart_fields`, `multipart_files`, `text`,
  `opaque`), so the limit can be sized from traffic rather than from refusals.
  It mirrors ModSecurity's `SecRequestBodyNoFilesLimit` with
  `SecRequestBodyLimitAction Reject`. The gateway's `MAX_INSPECTED_BODY_BYTES`
  (§1.1) stays the ceiling of the whole body, files included; a
  `max_data_bytes` above it changes nothing, and the load logs a WARN.
* **`0`** means no data limit below that ceiling: the deadline and its
  allowance are then what bound Lane 1. The load logs a WARN.

#### The deadline allowance — 240 ms per MiB

A request's Lane 1 deadline is

```
deadline_ms + deadline_ms_per_mib x (body bytes Lane 1 admitted / 1 MiB)
```

The bytes of a window are added when it is admitted, before it is scanned, so
each window brings its own share: 15 ms per 64 KiB window at the default, about
6 times a benign JSON window (2.3–2.5 ms of wall time) and about 1.3 times the
worst crafted window measured (11.7 ms). Linear work is therefore bounded by
the bytes a client sends, while a search that falls back to the slower engine
(about 90 ms per window) is refused after about three windows. The check, the
CPU clock, the 64 KiB scanned floor and the refusal are those of the deadline
below. `deadline_ms_per_mib = 0` restores an absolute deadline; otherwise it is
at most 10000. An upstream retry does not reset the allowance; Pingora's
retry bound (15 replays of at most 64 KiB) bounds what it adds.

**Bounds at the defaults.** Lane 1 spends at most 50 + 240 = 290 ms of CPU on
a request, plus the one scan the deadline lets finish (at most about 75 ms for
a members copy at the exact engine's speed), and at most 240 ms per MiB. A
benign 1 MiB JSON body costs about 40 ms (16 windows at about 2.4 ms).

#### `max_body_bytes` — the raw copies of file content, 64 KiB

`[content_security.lane1] max_body_bytes` now gates only what Lane 1 reads raw
of an `opaque` body and of a `multipart` body: their raw copies are read only
while the **whole** body is within it (the declared `Content-Length` and the
bytes so far). A multipart body's fields are read in every window whatever its
size, as `body(multipart-members)`. `0` keeps meaning unlimited: Lane 1 then
reads opaque bodies and multipart raw windows too, under the deadline and its
allowance; the load logs a WARN, and one more when the deadline is also set,
since such a body is then refused with `LANE1-002` once it passes it.

**Why Lane 1 needs a bound at all.** Unbounded, Lane 1 is where the CPU goes.
CPU µs/request over the same binary with detection off
([`tests/perf/RESULTS.md`](../tests/perf/RESULTS.md)):

| layer | small GET | 1 KiB JSON | 64 KiB upload | 1 MiB body |
|---|--:|--:|--:|--:|
| Lane 1, no bound | +137 | +1,057 | **+42,685** | **+257,772** |
| Lane 1, 64 KiB skip (before the data limit) | +137 | +1,057 | +385 | +3,646 |
| CRS PL1 | +144 | +801 | +295 | +7,099 |
| Lane 2 | +66 | +221 | +55 | +342 |

Those unbounded figures were measured before the Lane 1 patterns were made
linear-time (below), which took the worst 64 KiB input from about 160 ms to
about 9 ms; they are the reason a bound ships on, not the cost of the bound
that ships now. The CRS figures predate its streaming scanner (§1.3) and
`multiMatch`, and must be re-measured. Under the 64 KiB skip, a body over it
was not read by the four detectors at all, and a payload past the first window
of a large JSON, form or text body passed them; the data limit replaces that
skip with "read everything up to the limit, refuse above it", and the
allowance keeps the cost proportional to the bytes read.

**Why one bound rather than one per detector.** All four detectors read the
body through the single Lane 1 target collector, and the measurements show they
share no work — the per-detector deltas sum to the aggregate within 1–7%.
Those per-detector figures come from `tests/perf/results/lane1-bisect.json`,
recorded on the single-threaded, unbounded tree and **not re-measured**; the
structural conclusion — the detectors are additive, so one collector-level
bound governs all four — does not depend on the absolute values.
Per-detector control exists separately, as the per-host
`defense_config.sqli` / `.xss` toggles.

**A withheld body is a degrade, not a silent skip.** When `max_body_bytes`
withholds an opaque body or a multipart body's raw copies, three records are
written:

* a process counter (`lane1_body_skips()`) and
  `{subsystem="lane1_body",limit="max_body_bytes"}`, both counting **detector
  invocations** (four per withheld body window when all four detectors are on);
* a WARN, at most once per 30 s, naming the budget, the observed size, the host
  and the path. Grep for `Lane 1 body budget exceeded`;
* **`degraded` on the verdict**, set by `run_lane1`
  (`crates/waf-engine/src/checks/content_security/mod.rs`) when it collects the
  window. That flag reaches `SemanticVerdict::degraded` through `score()` and is
  persisted as the observation's `degraded` / `exhausted` columns, so "Lane 2
  reported nothing" cannot be read as "inspected and clean".

  Two limits on that record. The flag folds together with Lane 2's own budget
  exhaustion (§2.1) and with the data limit under `allow`, so the column does
  not say *which* bound degraded the request — the counters and the WARNs do.
  And a `degraded` verdict is persisted only when Lane 2 also produced a
  signal, since `dispatch_semantic` writes an observation for signal-bearing
  requests only; writing one per large upload would put an attacker-triggered
  database insert on the benign path (§7.9). For a benign upload the counters
  and the WARN are the record.

The state of `max_body_bytes` is announced once at startup: `Lane 1 body budget
ACTIVE` with the byte count, or a WARN when it is `0`.

**What this leaves open.**

* A body labelled with an opaque type, or sent untyped on a method other than
  `POST` with a NUL byte in its first window, that does not open a JSON or XML
  document is read by Lane 1 only up to 64 KiB, and by the CRS only through
  its 13 `REQUEST_BODY` rules, none of them an SQLi, XSS, RCE or LFI rule; it
  matters only for an origin that reads such a body as text or as a form.
* **gRPC and protobuf string fields (R-B58-4).** Protobuf carries a string
  field as verbatim UTF-8 in its wire format. An `application/grpc`,
  `application/grpc+proto`, gRPC-Web or `application/x-protobuf` request over
  64 KiB is opaque, so its strings are read by no Lane 1 detector, and by the
  CRS only through the `REQUEST_BODY` rules. A reader of the gRPC envelope and
  the protobuf wire format, which can hand the string fields to Lane 1, is the
  follow-up.
* **JSON gRPC messages are read as text.** An `application/grpc+json` or
  `application/grpc-web+json` body is read by Lane 1 in every window through
  its raw copies, the JSON-unescaped copy included, so a payload spelt with
  `\uXXXX` escapes is read decoded. Its 5-byte envelope keeps the document
  sniff from opening it, though, so its messages get no members copy, and the
  CRS reads them only through its `REQUEST_BODY` rules, as for the Connect
  streams of §1.3.
* An untyped binary `POST` over 64 KiB is read as text (the false-positive
  risk above).
* A multipart part with a `filename` is file content even when its part
  `Content-Type` is JSON, as in ModSecurity. In a large multipart body, a part
  without a name and the text before the first and after the last boundary
  are not among the fields Lane 1 reads; the CRS reads them.

#### Lane 1 pattern engine — linear time, no knob

The four detectors' rules run on the `regex` crate's lazy DFA, whose time is
linear in the input. Until this release some rules could make a search fall
back to the crate's slower exact engine on some inputs. Every rule now stays on
the lazy DFA, with the same matches (checked against the previous rules on
generated, fixture and corpus inputs by
`crates/waf-engine/tests/lane1_exact_parity.rs`). A value is still scanned raw
and in each decoded form that differs from it; the header scan budget below
counts every such copy.

Measured as the four detectors' thread time on one request with a 64 KiB body,
over the same 294 crafted and benign inputs with fresh caches: the worst input
took about 160 ms before and about 9 ms now; typical text takes 1.5–4 ms.

Each rule keeps a lazy DFA cache per worker thread, 2 to 8 MiB at most. A
search that fills a cache clears it and goes on. The `regex` crate gives a
search up and reruns it on its exact engine only after a cache has been cleared
three times over its life and then fills again with fewer than 10 bytes
searched per cached state since the last clear.
`crates/waf-engine/tests/lane1_dfa_stability.rs` pins that no rule clears its
cache three times over its corpus, and the cost harness
(`crates/waf-engine/tests/lane1_cost_timing.rs`) warms the command-injection
set's cache well past three clears and then finds no search given up on the
inputs that fill it fastest. A search that did fall back returns the same
verdict at a higher cost, about 20–25 ms per 64 KiB for the command-injection
set; the deadline below bounds that per request.

#### Lane 1 header scan budget — 256 KiB of copies, refuses

`[content_security.lane1] max_header_scan_bytes`, default **262144** (256 KiB),
`0` = unlimited, otherwise at least 16384. It bounds the header scope the four
pattern detectors read: the path, the query string, the cookie and the seven
scanned headers (§1.4), **each decoded copy counted**. A value is scanned raw,
URL-decoded and recursively decoded when those differ, so `%2541` costs three
copies; counting them means an encoding trick spends budget rather than buying
free work. Decoding never lengthens a value, so no copy is longer than its raw
form.

| Key | Default | Applies to | Exceed behaviour |
|---|---|---|---|
| `max_header_scan_bytes` | **262144** (`0` = unlimited) | the header scope of the four Lane 1 detectors, decoded copies included | **reject** — `431`, rule `LANE1-001`, before any of it is scanned |

The total is checked once the targets are collected and before the first scan,
in whichever phase collects the header scope. The refusal's detail names the
total, the budget and the three largest targets by label and length, never
their content. It is counted once per request, and a WARN (at most one line per
30 s, with a process total, the host and the path) says `Lane 1 header scan
budget exceeded`.

**Why a total rather than a cap per field.** At the same bound it refuses fewer
legitimate requests. One 20–30 KiB cookie is real traffic and passes; so does
a request with seven 16 KiB header fields (the audit-V1 inputs, §2.1). To use the budget an attacker has to spread
the payload over many fields, and that is exactly what the total counts.

**Why refuse rather than skip.** A skipped Lane 1 is a bypass: an attacker who
pads the request past the bound would have the four detectors look at nothing.
So the request is refused, the same way an over-long header line is (§1.1).
The bound is set far above ordinary traffic so that refusing is rare: the
largest benign requests in the test suite (a 16 KiB cookie, a 16 KiB `Referer`,
a 16 KiB dashboard URL, the seven-field V1 inputs) all pass.

#### Lane 1 deadline — 50 ms per request plus 240 ms per MiB, refuses

`[content_security.lane1] deadline_ms`, default **50**, `0` = off, otherwise
10 to 10000. It is the CPU time the four detectors may spend on one request,
summed over the header phase and every body window: each phase is charged the
CPU time of the thread that ran it. `deadline_ms_per_mib` (default **240**)
adds to it for every MiB of body Lane 1 admits (the allowance above).

| Key | Default | Applies to | Exceed behaviour |
|---|---|---|---|
| `deadline_ms` | **50** (`0` = off) | Lane 1 CPU time per request, all phases | **reject** — `403`, rule `LANE1-002`, before the next scan, once the request has scanned 64 KiB |
| `deadline_ms_per_mib` | **240** (`0` = no allowance) | added to `deadline_ms` per MiB of body admitted | as `deadline_ms` |

The deadline is checked before every (detector, target) scan, against
`deadline_ms` plus the allowance of the body bytes admitted so far. When the time
already spent plus the running phase reaches it, the request is refused with
`LANE1-002`, counted once, and a WARN (same throttle) says `Lane 1 deadline
reached`. The check reads wall time first, which over any interval is never
below the thread's CPU time; only once wall time reaches the deadline is the
thread's CPU clock read, and only CPU time refuses. A request's phases may run
on different worker threads, so each phase is timed on its own thread and
charged only its own CPU time. A scan that finishes past the deadline does not
refuse its own phase, because that inspection did complete; the next phase or
window refuses before it scans. The overrun is therefore at most one scan. It
mirrors the Lane 2 deadline (§2.1), but the action is refuse, not skip, for the
reason above.

**A request under 64 KiB of scanning is never refused for time.** The
deadline refuses only a request that has already scanned at least 64 KiB of
Lane 1 targets, header scope and body, summed over the four detectors: a
16 KiB query read by all four, for example. Below that the time is still
charged, but the request is neither refused nor marked. Lane 1 matching takes
linear time, so there the bytes bound the work: at most about one 64 KiB scan,
the overrun the deadline allows anyway. This keeps a typical request from
being refused on an overloaded host, and keeps the first requests a worker
thread serves, which also build that thread's regex caches, from being
refused for that. The 64 KiB is fixed, not a configuration key. The patterns
are process-wide statics, compiled when the engine is built, before it serves a
request, never on one; a configuration reload checks them again, through each
detector's fail-closed check, but compiles nothing new. A reload takes effect
for the deadline from the next phase of a request already in flight.

**A slow request is blocked, not passed.** The deadline refuses with `403`:
a request that has scanned 64 KiB and whose Lane 1 work takes more than
`deadline_ms` (50 ms by default) of CPU time is blocked, benign or not. A
typical request spends well under a millisecond in Lane 1; in the cost harness
the heaviest crafted header sets the envelope admits took up to about 14 ms at
a load average of 13 on 12 cores. The deadline counts the CPU time of the thread running each phase. Waiting for
a core, preemption and CPU quota throttling (a CFS or cgroup v2 `cpu.max`
stall) do not count, so a loaded or throttled host does not by itself refuse a
request. Two things still inflate it: slower execution on an efficiency core or
a busy SMT sibling, plus cache contention, which can reach about 2x on dense
input; and hypervisor steal time, where the guest kernel does not account for
it. The stacked worst case, the worst header phase plus two of the worst
admitted body windows, is about 37 ms and is crafted input, so refusing it
under such contention is acceptable. Benign requests stay at least 10x below
50 ms. If the thread CPU clock cannot be read when the configuration loads, the
deadline is wall time, which counts waiting and throttling too, and the load
logs one WARN saying so (`Lane 1 deadline on WALL time`). Refusals are counted
under `prxwaf_budget_events_total{subsystem="lane1",limit="deadline_ms"}` and
logged as `Lane 1 deadline reached`. If they hit legitimate traffic, raise
`[content_security.lane1] deadline_ms`, or set it to `0` to switch the
deadline off; the header scan budget and the body budget then bound the work
on their own.

**With `deadline_ms = 0`, only bytes bound the work.** The header phase reads
at most `max_header_scan_bytes` of copies. Body windows are read up to
`max_data_bytes` of data (above); an opaque body, and a multipart body's raw
copies, only while the whole body is within `max_body_bytes`. Each admitted
window is read raw, in its decoded forms and, for a JSON, XML or multipart
body, as its members copy. In the cost harness, at a load average of 13 on 12 cores,
the densest crafted inputs cost Lane 1 at most about 14 ms of wall time, and no
more CPU time, in a header phase at the 256 KiB budget, about 30 ms in a header
phase with both limits off (a 64 KiB query, a 32 KiB cookie and six 32 KiB
headers), and about 12 ms per admitted 64 KiB body window. Those figures hold
while every search stays on the lazy DFA; for the rare search that falls back,
no time bound applies, only the byte bound above.

**With `max_body_bytes = 0`.** An opaque body, or a multipart body's raw
copies, is read in full until the request's Lane 1 CPU time passes the
deadline and its allowance, and the request is then refused. The load logs a
WARN for that combination: raise `deadline_ms` or `deadline_ms_per_mib`, or set
`deadline_ms` to `0`, to inspect large bodies in full.

#### The three refusals

* `LANE1-001`, `LANE1-002` and `BODY-LIMIT-001` use `phase = owasp` in the
  security event, as `BODY-200002` does, and none is reported to the community
  feed.
* In a `log_only` host each is logged once, as a `LogOnly` decision with its
  security event, and the request is marked `degraded`. After a deadline or a
  data-limit refusal Lane 1 stops reading the request's body (after a
  data-limit refusal the CRS and the custom rules still read the window that
  crossed the limit); after a header-scope refusal later body windows scan the
  body only.
* Setting `max_header_scan_bytes` and `deadline_ms` to `0` and
  `over_data_limit` to `"allow"` is the runtime rollback. The window rule below
  stays and does not change decisions.
* The load logs a WARN when `max_header_scan_bytes`, `deadline_ms` or
  `max_data_bytes` is `0`, and when `over_data_limit` is `"allow"`.

#### Body windows do not re-scan header fields found clean

Every 64 KiB body window used to run the four detectors over the path, query,
cookie and headers again. Now the header phase records, on the request's
inspection state, that the header scope was scanned clean (or refused), with a
fingerprint of the path, query, cookie and scanned header fields. A later
window whose fingerprint matches collects and scans the body only; one whose
fingerprint differs, or a body inspected without a header phase, scans
everything as before. Scanning the same strings with the same detectors gives
the same answer, so decisions are unchanged. A header phase that found an
attack records nothing, so in a `log_only` host the body phase reports the hit
again exactly as before.

#### JSON and XML members as delimited values

The four detectors read an urlencoded form as `name=value&name=value`, where
each value ends at `&` or at the end of the body. They used to read a JSON or
XML body only as raw text and as a few decoded copies, in which a value still
ends at a quote or a `<`, so a value that an origin's parser decodes to a
command or a statement could reach the application in a shape the rules did
not match. Every admitted body window of a JSON or XML body now gets one more
target, `body(json-members)` or `body(xml-members)`: the members the
structured-body scanner (§1.3) decoded in that window, rendered as a form
without the percent-encoding.

* **Names.** A JSON value is named by its own key, at most 256 bytes; an array
  element, a comment's text and a literal extracted after a syntax error have
  an empty name. A key longer than 256 bytes is an entry of its own and its
  value is not named. An XML text run is named by the local name of the
  element tag before it, and an attribute value by the attribute's local name.
  Whitespace-only runs between elements are skipped.
* **Windows.** A value cut by the end of a window is rendered in both windows,
  the second repeating its last 4 KiB, as the scanner does for the CRS.
* **Cost.** The rendering reads only the window's own bytes. It is at most 1.5
  times the window plus 4 KiB (about 100 KiB for a 64 KiB window), and smaller
  for ordinary documents because quotes and punctuation are dropped. The rest
  of a body after a JSON syntax error is not rendered a second time: Lane 1
  already reads it as `body` and `body(json-unescaped)`, and its literals are
  rendered.
* **Multipart fields.** A multipart body's fields are rendered the same way,
  as `body(multipart-members)`: each field's `name=value`, long values in
  fragments with the same 4 KiB overlap. File payloads are never rendered.
* **What does not change.** The data limit (§2.2) decides which windows are
  read: a window it does not admit gets no members copy, exactly as it is not
  scanned.
* **Hosts without the CRS.** The scanner also runs there, on every window of a
  body, so that the data limit can class and count it and Lane 1 gets its
  members copy. A JSON or XML body it cannot read renders nothing, and is not
  refused for that, with two exceptions on a host where a Lane 1 detector is
  on. A routed XML body whose own encoding is off the XML allowlist (a UTF-32
  or EBCDIC signature, or an XML declaration whose `encoding` is off the
  allowlist or disagrees with the bytes), or whose DOCTYPE declares an entity
  or an attribute list or names an external subset, is decided by
  `content_security.uninspectable_body` as on a CRS host: `block` refuses it
  with `BODY-200002` and the condition's label (`xml_encoding` first when both
  are met), `allow` forwards it, counted under `structured_body/opt_out_allow`.
  Lane 1 cannot read such a body as an origin does: an EBCDIC or ISO-2022
  document decodes to other text than its bytes show, and the scanner never
  expands an entity reference that a parser joins into other text. Each is
  decided at the window that met it, whatever the scanner met first (a
  `charset` off the XML allowlist does not mask it), once per request, counted
  once under `structured_body/xml_encoding` or `xml_entity`; a `log_only` host
  logs it once. Every other structured-body condition counts nothing there:
  Lane 1 reads those bodies itself.

### 2.3 The CRS body budget

`[owasp] body_deadline_ms` and `body_deadline_ms_per_mib` in
`configs/default.toml`, validated in `crates/waf-common/src/config.rs`
(`OwaspConfig`) and enforced by `CrsBodyDeadline`
(`crates/waf-engine/src/checks/content_security/budget.rs`), which the CRS
checks before every rule it evaluates over a body window
(`crates/waf-engine/src/checks/owasp.rs`, `evaluate_rules` and `first_match`)
and before each window starts. The serialized defaults are
`DEFAULT_CRS_BODY_DEADLINE_MS` and `DEFAULT_CRS_BODY_DEADLINE_MS_PER_MIB`, so a
config that omits the keys and one that spells them out behave identically.

| Key | Default | Applies to | Exceed |
|---|---|---|---|
| `owasp.body_deadline_ms` + `body_deadline_ms_per_mib` | (100 ms + 2900 ms per MiB of body text the CRS reads: the bytes and each further reading of them) x the host's paranoia factor: 1.0 / 2.0 / 2.5 / 2.5 at levels 1 / 2 / 3 / 4 (`0` = off, each key) | CRS CPU over body windows per request | **reject** — `403`, rule `CRS-LIMIT-001`, once the CRS has read 64 KiB of body |

**What it bounds.** The CRS reads every body window (§1.2) with linear-time
engines, so its cost per request grows with the body, and the rate depends on
the body's shape and on the host's paranoia level. On the reference host
(below), performance cores: about 0.25 s per MiB of ordinary ASCII JSON at
level 1; 0.15-0.35 s per MiB of JSON, form, multipart or XML whose values are
Unicode prose at level 1, and up to about 0.55 s, 0.5 s and 0.6 s at levels
2, 3 and 4, where more rules run (levels 2 to 4 are within run-to-run noise
of each other). Crafted bodies cost more: non-ASCII letters between angle
brackets in one long parsed value reach 1.3 s per MiB at level 1, about 3.7
times the benign worst, and 1.3-1.6 s at levels 2 to 4, about 2.4-3.1 times
the benign worst there, while matching no rule. Nothing used to stop that, so
a large body cost CPU in proportion to its size. These are the costs since
the CRS regexes read their class escapes as ASCII (below); before, Unicode
prose cost six to eight times what ASCII JSON does.

**How the budget is sized.** Each request gets a CRS allowance of the host's
paranoia factor times `body_deadline_ms` plus `body_deadline_ms_per_mib` for
every MiB of body text the CRS has been handed; it is added when a window is
fed, so the allowance grows with the body. Over it the request is refused.

* **The text** of a window is its bytes, the 4 KiB overlap each window
  replays included, plus the text of every other reading the WAF gives the
  CRS of them, each reading counted (B61): a UTF-16 or UTF-32 body
  transcoded to UTF-8 (§2.2), and the NUL-stripped bytes its mirror reads;
  and each UTF-16 or UTF-32 reading of a multipart field value (§1.3). A
  body read only as its bytes counts its bytes, as before. The bytes count
  at their size; their text is the same, or larger where U+FFFD replaces
  bytes that are not UTF-8, and the harness measures the rate in the same
  unit, so that cost is in it. A reading counts the UTF-8 it produced:
  at most 1.5 bytes per byte read for UTF-16 (a CJK character, or a U+FFFD
  for a lone surrogate), at most one for UTF-32.
* **How many readings.** The specification caps them (§1.3, §2.2): a whole
  body is read as its bytes, in one transcoded form, and, when its zero
  bytes alone name that form (a sniffed body), as its mirror, at most 3.5
  times its bytes in text; a field value is read as its bytes and in at
  most three transcoded forms, three only when a byte-order mark of the
  other width opens a value whose `charset` fixes no byte order. The
  readings read a window's new bytes, never the overlap. So the text of a
  body is at most about five times its bytes (a field value: its bytes, two
  UTF-16 forms at 1.5 and one UTF-32 at 1). The budget grows with the text
  the CRS reads, which is at most a fixed small multiple of the body size,
  so the bound stays linear in the body: a UTF-16 field whose `charset`
  names the byte order is read twice (about 2.5 times its bytes for CJK,
  1.5-2 for Latin prose), one whose `charset` does not, three times (about
  4 times for CJK).
* **The floor** (below) counts the body's bytes, never the text of their
  readings: a small body is never refused because it is read more than
  once.

* **The level** is the one the CRS evaluates the request at: the host's
  `defense_json.owasp_paranoia`, or 1 when the host sets none (there is no
  global paranoia key). A level below 1 counts as 1, and one above 4 as 4,
  which evaluates the same rules.
* **The factors** are fixed in code (`CRS_BODY_PARANOIA_FACTOR_TENTHS` in
  `crates/waf-engine/src/checks/content_security/budget.rs`), not
  configuration: each is the costliest benign shape's CRS time at that level
  over the same at level 1, medians on the performance cores, rounded up to a
  tenth, and never below the factor of the level beneath it, since a level
  evaluates every rule of the levels below. The shipped factors, 2.0, 2.5
  and 2.5 at levels 2, 3 and 4, were measured before the CRS read its class
  escapes as ASCII (below): 1.99, 2.34 and 2.14 over five runs, one later run
  2.47 at level 3, and 2.5 for margin against that noise. Since then the
  ratios are lower: 1.58, 1.52 and 1.67 in the run tabled below, which gives
  1.6, 1.6 and 1.7 (1.21, 1.26 and 1.27 on the efficiency cores), and 1.2,
  1.4 and 1.4 in a second run. The factors are kept: they are above every
  ratio measured, and a larger factor never creates a refusal. The keys set
  the level 1 budget.
* **The rate** (`body_deadline_ms_per_mib`, default 2900) is 1.5 times the
  costliest benign shape at level 1 on the efficiency cores, its slowest run,
  rounded up to 100 ms. Since the budget counts the text of every reading
  (B61), the harness also measures UTF-16 and UTF-32 bodies and form fields,
  and the costliest benign shape is one of them: a UTF-16 CJK field whose
  `charset` names no byte order, read as its bytes and in two forms, 1929 ms
  per MiB of text at its slowest on the efficiency cores (1-minute load
  average 9-29), which gives 2900. Every body read only as its bytes costs
  less in that run (1430, `json-cjk-no-blanks`). Before, B62 sized the rate
  on the bodies read only as their bytes: 1767 ms per MiB, JSON records of
  Unicode prose with no-break spaces (`json-comments-nbsp`), in B62's run
  tabled below (load 18-26), gave 2700; a second B62 run, at a load of
  18-71, measured 1440 ms per MiB (`json-unicode-prose`). Before the CRS
  read its class escapes as ASCII the same method gave 9100.
* **The reference host** is the development machine the figures below were
  taken on: an Apple M2 Max, 8 performance and 4 efficiency cores, macOS. The
  efficiency cores stand in for slower server hardware: the same body costs
  3.8-5.2 times as much CPU time there at level 1 (1.8-5.4 times over every
  shape and level). On hardware slower than that, or where a busy SMT
  sibling slows a core, re-run the harness (below) and raise the rate.

What that leaves, per level, for the costliest benign body:

| Level | Budget per MiB | Benign worst, performance cores | Benign worst, efficiency cores (slowest run) | Headroom on efficiency cores |
|---|---|---|---|---|
| 1 | 2.9 s | 0.34 s (0.59 s) | 1.8 s (1.93 s) | 1.6x (1.5x) |
| 2 | 5.8 s | 0.54 s (0.78 s) | 2.2 s (2.53 s) | 2.6x (2.3x) |
| 3 | 7.25 s | 0.52 s (0.78 s) | 2.3 s (2.60 s) | 3.2x (2.8x) |
| 4 | 7.25 s | 0.57 s (0.78 s) | 2.3 s (2.62 s) | 3.2x (2.8x) |

Outside brackets: B62's run, bodies read only as their bytes. In brackets:
per MiB of text, with the UTF-16 multipart fields, in the run of the text
count (below), where they are the benign worst at every level.

**A backstop, not a fix.** The budget does not make the CRS cheaper; the
ASCII class escapes (below) did, and the rate was measured after them. It is
sized above the benign cost on slow cores, so on the reference host's
performance cores it refuses only a body that costs about five times the
benign worst per MiB of text at level 1 (eight times the worst of the bodies
read only as their bytes), and on its efficiency cores one that costs 1.5
times as much (more at levels 2 to 4, whose factors sit above the measured
ratios). The crafted shapes above stay inside it at every level on
the performance cores. On the efficiency cores the costliest of them exceed
it at level 1: in B62's run at its keys (2700 ms per MiB) five were refused
there in one to all three of their runs (non-ASCII letters between angle
brackets, or no-break spaces, in one long value), which is acceptable
because they match no rule; at levels 2 to 4 none was. They cost up to about four times the benign
worst, so on a host slower than the efficiency cores the margin between them
and benign traffic narrows first.

**What is charged.** The CPU time of the thread that runs each body window's
CRS evaluation, summed over the request's windows. The header phase is not
charged: it runs once per request, its head part is memoised for the windows
(below), and the gateway's head limits bound it. The check reads wall time
first, which over any interval is never below the thread's CPU time; only once
wall time reaches the allowance is the CPU clock read, and only CPU time
refuses, so waiting for a core, preemption and CPU quota throttling do not
refuse a request. A rule that finishes past the allowance completes; the next
rule's check refuses, so the overrun is at most one rule over one window, plus
building that window's view (the multipart envelope and the percent-decoded
body), which runs between the window's own check and its first rule's and is
linear in the window. If the thread CPU clock cannot be read when the
configuration loads, the budget is wall time, which also counts waiting, and
the load logs one WARN saying so (`CRS body budget on WALL time`). The clock
is the inspection clock Lane 1's deadline uses (§2.2).

**A request under 64 KiB of body is never refused for time.** The budget
refuses only once the CRS has been given at least 64 KiB of body, the window
being read included, whatever its readings. Below that the time is still charged, so a request that
reaches 64 KiB with its allowance already spent is refused at the first check
of the window that reaches it. The 64 KiB is fixed, not a configuration key.
What that leaves unbounded is one window's worth: a body just under 64 KiB
costs at most 23 ms of CRS time at level 1 on the reference host's
performance cores for the benign shapes, and 82 ms, 87 ms, 106 ms and 87 ms
at levels 1 to 4 for the costliest crafted ones (122 ms benign and 394 ms,
350 ms, 346 ms and 327 ms crafted on its efficiency cores).

**What a refusal does.**

* The request is refused with `403`, rule `CRS-LIMIT-001`, `phase = owasp`,
  with a detail naming the keys, the allowance, the time spent, the MiB of
  body read and the MiB of text read. It is not reported to the community
  feed: the client went over a limit, it was not seen attacking.
* A window whose evaluation had already settled the verdict before the budget
  ran out keeps that verdict and its rule: a `deny` rule that matched, or an
  anomaly score at the threshold. Only an evaluation still short of a verdict
  is refused.
* It is counted once per request under
  `prxwaf_budget_events_total{subsystem="crs",limit="body_deadline_ms"}` and
  under `prxwaf_detections_total{phase="owasp"}` as a block, and logged as
  `CRS body budget reached`, throttled to one WARN per 30 s that carries the
  running count of refusals.
* Every refused request is marked `degraded` on its inspection state. In a
  blocking host the request ends there. In a `log_only` host it is logged
  once, as a `LogOnly` decision with its security event, and the CRS stops for
  the rest of that request; `prxwaf_degraded_requests_total` counts the
  request only if Lane 2 runs on a later body window of it, so on a host
  without Lane 2 the refusal counter is the only count.

**Rollback.** If refusals hit legitimate traffic, raise
`body_deadline_ms_per_mib` (or `body_deadline_ms` for small bodies), or set
either key to `0` to switch the budget off; the CRS then reads every window
with no time limit, as before, and the load logs a WARN saying the budget is
`DISABLED`. A key outside its range fails the load: `body_deadline_ms` is `0`
or 10 to 10000, `body_deadline_ms_per_mib` is at most 60000.

**Bound at the defaults.** CRS body work is at most the factor times (100 ms
plus 2900 ms per MiB of text read), plus one rule and one window's view. The
body data limit (§2.2) comes first: a body whose counted data passes 1 MiB is
refused with 413 at the window that crosses it, so the CRS reads at most 1 MiB
of a parsed or text body, 1.06 MiB with the overlap: about 3.2 s at level 1,
6.4 s at level 2 and 8.0 s at levels 3 and 4 for a body read only as its
bytes. Every reading beside the bytes is of counted data (a UTF-16 or
UTF-32 body or field value; file payloads are read only as their bytes),
so its text adds at most four times that 1 MiB: at most about 5.1 MiB of
text, 14.8 s at level 1, 29.6 s at level 2 and 37.0 s at levels 3 and 4,
for a crafted body. The data limit does not count multipart file payloads or
`opaque_types` bodies, and it does not stop the CRS with
`over_data_limit = "allow"`, with `max_data_bytes = 0` or in a `log_only`
host. There the budget is the only bound on the 10 MiB the gateway inspects by
default (§1.2): about 31 s at level 1, 62 s at level 2 and 78 s at levels 3
and 4, the overlap included, for a body read only as its bytes, and, for a
crafted one whose every byte is a field value read in three forms, about
50.7 MiB of text: 147 s, 294 s and 368 s. That ceiling is loose because it
sits above the benign cost of slow cores; what it rules out is a body that
costs more per MiB of text than 1.5 times the benign worst there. The
crafted multipart shapes the harness measures (below) cost at most 3.3 s per
MiB of text on the efficiency cores, and none was refused.

**Measured: CRS CPU time per MiB of text.** One command prints the table
below and the factors and rate derived from it:

```text
CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
  cargo test --release -p waf-engine --test crs_body_cost_timing -- --ignored --nocapture
```

`crates/waf-engine/tests/crs_body_cost_timing.rs` (ignored by default)
inspects 1 MiB bodies as the gateway inspects them, 64 KiB windows with the
4 KiB overlap, with the shipped CRS at paranoia levels 1 to 4 and Lane 1,
Lane 2 and the body data limit off. The figure is the budget's own charge
divided by the text the CRS read, the unit the allowance counts; for a body
read only as its bytes that is its bytes. The performance-core column runs in the
test process at the default scheduling class, 5 runs per shape and level;
the efficiency-core column runs in one child per level started under
`taskpolicy -b`, which macOS confines to the efficiency cores, 3 runs each
(on Linux it is empty and the rate is sized from the other column).
That the children ran on the efficiency cores was checked two ways: `ps -M`
showed their threads at priority 4 against the parent's 31, and the same
shape costs 2-5 times as much CPU time in the efficiency column. Release
build with LTO off and 16 codegen units, the four children and the parent
running at once, load 18-26 on 12 cores (8 performance, 4 efficiency).
No benign run was refused at the keys of the time (9100 ms per MiB), nor in
B62's second run at its keys (2700 ms per MiB, load 18-71, its
efficiency-core children slowed to 39 minutes by other work on the host),
in either column. Medians, CPU ms per MiB:

| Shape | PL1 | PL2 | PL3 | PL4 | PL1 eff. | PL2 eff. | PL3 eff. | PL4 eff. |
|---|---|---|---|---|---|---|---|---|
| json-ascii | 242 | 274 | 314 | 376 | 1005 | 1397 | 1552 | 1556 |
| json-unicode-prose | 309 | 400 | 440 | 519 | 1596 | 2076 | 2157 | 2179 |
| json-unicode-long-strings | 269 | 337 | 365 | 450 | 1272 | 1600 | 1694 | 1702 |
| json-cms-rich-text | 257 | 324 | 347 | 412 | 1176 | 1486 | 1531 | 1534 |
| json-one-article | 263 | 342 | 376 | 413 | 1236 | 1541 | 1558 | 1579 |
| json-comments-nbsp | 344 | 542 | 522 | 573 | 1716 | 1949 | 1894 | 1884 |
| form-ascii | 158 | 247 | 250 | 273 | 681 | 900 | 965 | 977 |
| form-unicode | 155 | 233 | 217 | 237 | 597 | 890 | 894 | 892 |
| multipart-unicode-fields | 248 | 371 | 329 | 365 | 932 | 1396 | 1434 | 1448 |
| xml-unicode | 224 | 306 | 351 | 333 | 1003 | 1284 | 1297 | 1296 |
| text-ascii | 4 | 5 | 5 | 5 | 21 | 23 | 25 | 22 |
| text-unicode-prose | 7 | 7 | 9 | 7 | 24 | 33 | 32 | 35 |
| crafted: json-many-short-members | 120 | 202 | 253 | 230 | 628 | 973 | 476 | 546 |
| crafted: json-cjk-no-blanks | 320 | 450 | 530 | 479 | 1589 | 2014 | 2181 | 2130 |
| crafted: form-many-short-params | 282 | 353 | 435 | 388 | 1295 | 1077 | 907 | 904 |
| crafted: multipart-many-tiny-parts | 101 | 149 | 194 | 170 | 443 | 336 | 617 | 665 |
| crafted: xml-many-attributes | 33 | 51 | 62 | 55 | 143 | 220 | 244 | 250 |
| crafted: text-cjk-no-blanks | 4 | 4 | 4 | 4 | 14 | 16 | 22 | 23 |
| crafted: text-punctuation | 3 | 4 | 6 | 4 | 6 | 20 | 16 | 13 |
| crafted: json-one-string-lt-slash-e | 1263 | 1339 | 1626 | 1351 | 4593 | 4626 | 3515 | 3342 |
| crafted: json-one-string-angle-cjk | 908 | 960 | 972 | 964 | 3394 | 3135 | 2999 | 2953 |
| crafted: json-one-string-lt-e | 1079 | 1182 | 1195 | 1181 | 3324 | 3454 | 4994 | 5078 |
| crafted: json-records-lt-slash-e | 489 | 613 | 621 | 722 | 1387 | 2722 | 1829 | 1611 |
| crafted: json-one-string-nbsp | 687 | 771 | 775 | 926 | 2987 | 1632 | 1843 | 2008 |
| crafted: json-records-a-nbsp | 338 | 486 | 478 | 480 | 1732 | 1908 | 2021 | 2051 |
| crafted: json-records-unicode-spaces | 335 | 493 | 468 | 478 | 836 | 2080 | 2163 | 2190 |
| crafted: xml-nbsp-text | 633 | 714 | 715 | 717 | 1354 | 3149 | 3140 | 3142 |
| crafted: json-records-unicode-digits | 410 | 536 | 551 | 556 | 1767 | 2464 | 2553 | 2575 |

The bodies and fields with more than one reading (B61) were measured in a
later run, per MiB of text, the unit the budget counts since: release build
with LTO off and 16 codegen units, 5 runs and 3 on the efficiency cores,
1-minute load average 9-29 (5-minute 14-18), at the rate of the time (2700
ms per MiB, before it was raised to 2900 from this run). On the performance
cores the shapes above measured within 15 % of the table; no benign run was
refused at any level in either column, and the three costliest crafted JSON shapes were
refused on the efficiency cores at level 1, as before. Medians, CPU ms per MiB of text:

| Shape | PL1 | PL2 | PL3 | PL4 | PL1 eff. | PL2 eff. | PL3 eff. | PL4 eff. |
|---|---|---|---|---|---|---|---|---|
| json-cjk-no-blanks | 319 | 438 | 465 | 472 | 1351 | 1423 | 1490 | 1506 |
| u16-json-ascii | 106 | 172 | 171 | 237 | 441 | 509 | 577 | 600 |
| u16-json-unicode-prose | 155 | 212 | 226 | 233 | 527 | 712 | 739 | 733 |
| u16-json-cjk-prose | 167 | 229 | 241 | 245 | 448 | 731 | 799 | 785 |
| u16-json-cjk-no-blanks | 167 | 228 | 242 | 240 | 567 | 771 | 777 | 804 |
| u16le-json-cjk-prose | 167 | 228 | 242 | 239 | 576 | 756 | 826 | 874 |
| u16-json-cjk-prose-two-forms | 167 | 229 | 237 | 242 | 580 | 828 | 824 | 819 |
| u16-json-ascii-two-forms | 102 | 153 | 166 | 170 | 362 | 529 | 626 | 620 |
| u16-xml-unicode | 91 | 119 | 127 | 126 | 278 | 382 | 418 | 440 |
| u16le-xml-unicode | 93 | 119 | 127 | 127 | 298 | 394 | 423 | 420 |
| u16-mp-le-cjk | 586 | 748 | 775 | 774 | 1826 | 2442 | 2474 | 2487 |
| u16-mp-bare-cjk-le | 547 | 693 | 701 | 701 | 1847 | 1904 | 1676 | 1706 |
| u16-mp-bare-cjk-be | 543 | 666 | 684 | 673 | 1819 | 1448 | 1624 | 1702 |
| u16-mp-le-prose | 233 | 302 | 316 | 382 | 606 | 612 | 862 | 956 |
| u16-mp-bare-prose-be | 202 | 283 | 328 | 297 | 642 | 758 | 902 | 893 |
| u16-mp-bare-ascii-be | 284 | 351 | 364 | 365 | 758 | 1112 | 1191 | 1197 |
| crafted: u32-mp-utf16-mark-cjk | 569 | 687 | 707 | 703 | 1267 | 2294 | 2332 | 2389 |
| crafted: u16-mp-bare-80-80 | 716 | 808 | 930 | 820 | 2166 | 2729 | 3310 | 3322 |

A UTF-16 field costs more per MiB of text than a UTF-16 body: the CRS reads
its bytes, U+FFFD for every byte at or above 0x80, as an argument and in
the body, besides its UTF-16 text. A body whose `charset` names no byte
order (`-two-forms`, .NET's `Encoding.Unicode`) is refused on a host
without Lane 1 (`BODY-CHARSET-001`, §2.2); the harness measures its CRS
cost all the same.

JSON of Unicode prose now costs about 1.5 times ASCII JSON at level 1 and
1.4 times at level 4 on the performance cores, where it cost six to eight
times before (the interleaved measurement below), and the costliest benign
shape, prose with no-break spaces, up to 2.0 times in this run. `text/plain`
is cheap because its body becomes no
arguments: only the few rules that read the raw body see it. The costliest
crafted shapes put non-ASCII letters between angle brackets in one long
value. They cost less than before (1.3 s per MiB at level 1, from 3.2 s), but
more as a share of the benign worst, 3.7 times at level 1 and 2.4-3.1 times
at levels 2 to 4, because the benign cost fell further.

#### The class escapes read as ASCII

The CRS writes its regexes for PCRE, which ModSecurity runs without `UCP`:
there `\b`, `\w`, `\d` and `\s` are ASCII (`[0-9A-Za-z_]`, `[0-9]`,
`[\t\n\x0B\f\r ]`, and the boundary between an ASCII word character and
anything else), and Coraza, on Go's `regexp`, reads them as ASCII too. The
`regex` crate gives them Unicode meaning, and a Unicode word boundary keeps
its lazy DFA off any text with a non-ASCII byte, so every value of Unicode
prose went to a slower engine. When the CRS rules load, each regex condition is now parsed
into the `regex` crate's syntax tree, `\b`, `\B`, `\w`, `\W`, `\d`, `\D`,
`\s` and `\S` are replaced by their ASCII forms, and the tree is printed back
and compiled (`crates/waf-engine/src/checks/owasp/ascii_classes.rs`).
Explicit Unicode classes (`\p{L}`), literal non-ASCII text and an escaped
backslash are untouched, and the YAML stays as converted from upstream. Under
`(?i)` an ASCII `\w` would also fold to `ſ` and the Kelvin sign, which PCRE's
`\w` never matches, so it is compiled with case folding off. A pattern that
cannot be rewritten exactly is not compiled with Unicode classes: its rule is
refused at load with a WARN (`regex refused`) and the load counts as
degraded. Of the 282 regex conditions in the shipped CRS, 155 hold one of the
escapes and are rewritten, and none is refused; the load logs that count at
INFO.

Cost, level 1, the same harness and method before and after, medians, CPU ms
per MiB:

| Shape (PL1) | before | after | before eff. | after eff. |
|---|---|---|---|---|
| json-ascii | 256 | 242 | 915 | 1005 |
| json-unicode-prose | 1520 | 309 | 3202 | 1596 |
| json-unicode-long-strings | 1585 | 269 | 5531 | 1272 |
| json-cms-rich-text | 1785 | 257 | 4352 | 1176 |
| json-one-article | 1753 | 263 | 5253 | 1236 |
| json-comments-nbsp | 1525 | 344 | 5944 | 1716 |
| form-ascii | 190 | 158 | 465 | 681 |
| form-unicode | 883 | 155 | 3343 | 597 |
| multipart-unicode-fields | 1601 | 248 | 6163 | 932 |
| xml-unicode | 1414 | 224 | 5311 | 1003 |
| text-ascii | 5 | 4 | 22 | 21 |
| text-unicode-prose | 10 | 7 | 24 | 24 |
| crafted: json-many-short-members | 159 | 120 | 612 | 628 |
| crafted: json-cjk-no-blanks | 1403 | 320 | 4901 | 1589 |
| crafted: form-many-short-params | 367 | 282 | 1122 | 1295 |
| crafted: multipart-many-tiny-parts | 124 | 101 | 278 | 443 |
| crafted: xml-many-attributes | 40 | 33 | 100 | 143 |
| crafted: text-cjk-no-blanks | 4 | 4 | 9 | 14 |
| crafted: text-punctuation | 3 | 3 | 13 | 6 |
| crafted: json-one-string-lt-slash-e | 3209 | 1263 | 11890 | 4593 |
| crafted: json-one-string-angle-cjk | 3043 | 908 | 5671 | 3394 |
| crafted: json-one-string-lt-e | 3343 | 1079 | 6294 | 3324 |
| crafted: json-records-lt-slash-e | 1856 | 489 | 7643 | 1387 |
| crafted: json-one-string-nbsp | 2372 | 687 | 10203 | 2987 |
| crafted: json-records-a-nbsp | 1853 | 338 | 7607 | 1732 |
| crafted: json-records-unicode-spaces | 1810 | 335 | 6084 | 836 |
| crafted: xml-nbsp-text | 2139 | 633 | 7917 | 1354 |
| crafted: json-records-unicode-digits | 1290 | 410 | 3232 | 1767 |

Those two columns come from separate runs at different loads (1-minute load
average 20-55 before, 18-26 after). An interleaved run compares the two
builds under the same load: the harness's per-level child mode, the build
before and the build after alternated one run at a time, A then B and B then
A over three rounds, at levels 1 and 4 on the performance cores, with a
1-minute load average of 20.7-28.9 recorded before each run. Medians of the
three, CPU ms per MiB:

| Level | Shape | before | after | after / before |
|---|---|---|---|---|
| 1 | json-ascii | 198 | 199 | 1.00 |
| 1 | json-unicode-prose | 1179 | 303 | 0.26 |
| 1 | json-comments-nbsp | 1226 | 334 | 0.27 |
| 4 | json-ascii | 316 | 308 | 0.98 |
| 4 | json-unicode-prose | 2520 | 430 | 0.17 |
| 4 | json-comments-nbsp | 2617 | 462 | 0.18 |

JSON of Unicode prose costs 1.52 times ASCII JSON at level 1 (1.51-1.53 in
each round) and 1.39 times at level 4, where it cost 5.95 and 7.97 times
before; prose with no-break spaces costs 1.68 and 1.50 times, from 6.19 and
8.28. ASCII JSON costs the same.

**Detection.** ASCII text matches exactly as before: every shipped regex
gives the same match and capture spans with either reading over the Lane 1
fixture corpus (`every_shipped_regex_agrees_with_its_original_on_ascii_text`
in `checks/owasp.rs`). On non-ASCII text the rules now match where upstream's
do, and each change below was checked against PCRE2 without `UCP` (ModSecurity's
mode), which gives the new result, and with `UTF` and `UCP`, which gives the
old one:

* A non-ASCII letter is a non-word character. CRS-942460 (`\W{4}`, level 3,
  warning) matches four of them in a row; CRS-942361 (level 2) reads text in
  another script before `union` as the leading non-word run it looks for;
  CRS-942130 (level 2) finds a word boundary where a digit follows such a
  letter.
* A word boundary falls between a non-ASCII letter and the ASCII letters
  after it. CRS-942150 and CRS-942410 (level 2, SQL function names followed by
  `(`) read `Köln (` as `ln(` and `Haßelt (` as `elt(`.
* A no-break space or an ideographic space is not a blank. CRS-942190,
  942260, 942360 and 942362 no longer read one as the space between two SQL
  keywords; other rules (CRS-942270, and libinjection's CRS-942100) still
  block the same probes.

Over probes of CJK, Cyrillic and Arabic prose, of nine attack payloads spaced
from and glued to text in each script, and of Unicode digits and spaces, no
verdict changes at levels 1, 2 and 4. The Latin probes do change: the text of
upstream's false-positive test 942151-12 (`Haßelt (1599)`) is now blocked at
level 2, and `Grüße aus Köln (NRW)` at levels 2 and 4, as upstream blocks them
(`non_ascii_text_changes_only_the_named_rules`). The CRS regression suite
agrees: in log mode no test changes at levels 1, 2 and 4; in cloud mode one
does, 942151-12 at level 2, a test that only forbids rule 942151 and that
942410 now blocks. Lane 2 does not run the CRS, and its corpus gives the same
status for every request in shadow and enforce mode.

There is no switch back. The Unicode readings were never upstream's, and the
rules were tuned for the ASCII ones; a host that sees the level 2 match on
such text treats it as any other CRS false positive at that level.

#### The per-window cost

The CRS runs once in the header phase and once per body window (§1.2), and each
run scores the whole request from zero: header matches contribute in every
window, so a header warning and a body warning still reach the threshold
together in whichever window the body warning appears. Every run used to
re-test every header and request-line value as well, so a large head was paid
once per 64 KiB of body.

**Now each rule's head part is evaluated once per request.** A rule matches
when some value it reads satisfies it; every such value comes from the head
(path, query, cookies, headers) or from the body window. The head part is a
function of the head alone, so it is computed in the first evaluation of the
request and kept as one bit per rule in the request's
`ContentInspectionState` (`CrsHeadMemo` in
`crates/waf-engine/src/checks/owasp.rs`). Later windows evaluate only the body
part of the rules whose head part did not match. The memo keeps whether a rule
matched, never a score, so verdicts, scores and audit records are byte-identical
to evaluating everything in every window. It is keyed by a fingerprint of the
head, the request id and the rule list, so a head an engine step changes, a
reused state or a replaced rule list is evaluated afresh. A rule whose chain
reads the body is evaluated in full every time; no shipped rule does.

**Cost model per request.** Header phase: the head part of every rule, plus the
body part of the rules that read the body. Each later window: the body part of
the rules whose head part did not match. The rules over the head are evaluated
once per request; the body is paid per window. Two terms stay linear in the head:
the fingerprint, a keyed hash of the whole head computed in every window (about
0.29 ms at a 1 MiB head, release build, so about 47 ms over the 160 windows of a
10 MiB request), and, on HTTP/3, a second evaluation of the head when the
buffered body length differs from the declared `Content-Length` (including a
missing header), because the content length is part of the fingerprint. That
second evaluation happens once per request, not per window.

| Per request, measured | Figure |
|---|---|
| Header phase, browser request (369 B head) | 0.1 ms |
| Header phase, 64 KiB of Unicode query and cookie | 58-95 ms |
| Header phase, about 300 KiB of Unicode head (`envU`) | 75-116 ms |
| Later 64 KiB `text/plain` window, `envU` head: before → after | 99-101 ms → 0.6 ms |
| Later 64 KiB JSON window, `envU` head: before → after | 181-185 ms → 86-88 ms, the same as with a browser head |
| 160 windows (10 MiB) of `text/plain`, `envU` head, total: before → after | 15.8-16.1 s → 0.1 s |

The header-phase rows were measured with the CRS alone (release build, LTO off,
16 codegen units, load 16-28 on 12 cores); the window rows come from
`crates/waf-engine/tests/crs_head_memo_timing.rs` on the same build profile at
load 6-24 on 12 cores, with JSON leaves of Unicode prose. Absolute times are
inflated by the load; the ratios hold. All rows were measured before the CRS
read its class escapes as ASCII (above) and have not been measured again.

**What still bounds it, and what is open.** The header phase is linear in the
head bytes (the CRS engines are linear-time) and bounded only by the gateway's
whole-head limits (§1.1): about 1 MiB on HTTP/1.1, and
`max_header_list_size_bytes` on HTTP/2 and HTTP/3, which defaults to 64 KiB but
is operator-settable with no upper bound, so the header-phase cost scales with
whatever it is set to. About 150 ms is computed at the 1 MiB HTTP/1.1 head.
The body part of JSON, form, multipart and XML bodies is the largest CRS cost
left, and the body budget above bounds it per request; its rate sits above
the benign cost, so the cost itself stays: about 0.25 s per MiB on ordinary
JSON and up to about 0.35 s per MiB at level 1, and 0.6 s at level 4, when
the values are Unicode prose (performance cores). That cost does not
depend on the head: the memo neither causes nor changes it, and a browser-sized
head pays the same per window (the table above).
One decision is open: gateway head caps tighter than today's. The ASCII class
escapes in the CRS regexes are done (above).

### 2.4 JSON-unescaped copies — no knob

An origin that JSON-decodes a query parameter, a form field, a cookie or a
multipart part reads a backslash escape as the character it encodes. Both
detection lanes read one JSON-unescaped copy of such a value: its escapes
decoded once (JSON's, plus JSON5's `\xHH` and line continuations). No key, no
refusal and no counter is added; the bound is structural, and the rollback is
the code revert.

| Where | Copy | Bound |
|---|---|---|
| CRS `ARGS_GET`, `ARGS_POST` (urlencoded, JSON members, multipart fields), `REQUEST_COOKIES` | one member per value whose escapes change it, under the same name, after every original; a cookie value is percent-decoded once first | one copy per member at most, none longer than its original, made after the member caps and the fold (`MAX_FORM_ARGS`, the JSON and multipart per-window caps): each collection holds at most twice the members and bytes it held |
| Lane 1 path, query, cookie | `<field>(json-unescaped)`, from the field decoded once (raw when decoding changes nothing) | one more header-scope target per field, no longer than its source, counted by `max_header_scan_bytes` (§2.2) |
| Lane 1 body window, `application/x-www-form-urlencoded` only | `body(decoded-json-unescaped)`, from the body decoded once, when decoding changed it | one more target per admitted window, no longer than the window |
| Lane 1 multipart members (§2.2) | `body(multipart-members-json-unescaped)`, from the window's `body(multipart-members)` | one more target per admitted window, no longer than the members copy |
| CRS `REQUEST_COOKIES`, when the `Cookie` header holds a backslash | the values as Python frameworks read them, `\ooo` octal and `\X` escapes decoded (`checks/cookie_unquote.rs`): R0, each `;`-split value in double quotes unquoted (Django, Starlette, Tornado, Falcon, Sanic, Litestar; a chunk without `=` is a value); R1, each double-quoted string after an `=` (Werkzeug, `SimpleCookie`, aiohttp); R2, each value WebOb's parser finds, quoted or not, except a quoted value it reads on past its closing quote (see **Cookie residuals**). Each reading also read as UTF-8 where an escape wrote a byte of 0x80 or more and that reads differently, and each followed by its copy percent-decoded once and JSON-unescaped once; R1 and R2 readings only where new | see **Cost** below |
| Lane 1 cookie, when the header holds a backslash | `cookie(unquoted)` (R0); `cookie(unquoted-decoded)`, that percent-decoded once where it differs (Litestar); `cookie(unquoted-json-unescaped)`; `cookie(escapes-decoded)`, the header with every escape decoded once, globally, which holds each R1 and R2 reading as a substring; `cookie(escapes-decoded-utf8)`, that read as UTF-8 where it differs | at most five more header-scope targets, each no longer than the header, counted by `max_header_scan_bytes` (§2.2) |

More Lane 1 body copies that are not JSON-unescaped sit beside these. A body
whose byte order no `charset` fixes is decoded in each other form it may be
read in (§2.2): `body(transcoded-utf-16le)` and the like besides
`body(transcoded)`, one more target per form per admitted window, each at most
1.5 times the window (three UTF-8 bytes per UTF-16 code unit), one for an
alias, a bare `utf-16` or a mark against the order named, at most three for a
crafted header. They have no JSON-unescaped copy of their own.

**Cost.** A value without a backslash costs one byte search and nothing else.
CRS `ARGS` work grows at most twofold per evaluation, and only for values that
hold a backslash. The cookie readings are bounded in bytes of the folded
`Cookie` header, *h*, at most 32 KiB (`MAX_FOLDED_HEADER_BYTES`). No reading
is longer than the text it decodes, the UTF-8 reading is no longer than the
Latin-1 one, and a JSON copy is no longer than its source. R0 reads the
values, which total less than *h*; R1 reads the insides of quoted strings,
which do not overlap (two strings share at most a quote), so at most *h*; R2
reads WebOb's values, which do not overlap either, so at most *h*. Each R0 value, R1
string and R2 pair adds at most four members (the Latin-1 and UTF-8 readings
and a JSON copy of each), so the B107 members of `REQUEST_COOKIES` total at
most twelve times *h* bytes. In practice they are far fewer: the UTF-8 form
exists only for high octal escapes, the JSON copy only where an escape or `%`
is left, and a reading that repeats a raw value or an earlier copy is dropped.
On Lane 1 the five cookie targets add at most five times *h* header-scope bytes.
An octal escape of `\200` or more decodes to a character outside ASCII, which
costs the CRS transforms more per byte, bounded by the same text sent raw.
Measured at the 32 KiB fold on eleven shapes built to make the readings dear
(2,000 to 3,000 pairs, or one value, each holding backslashes), release
build, the least CPU of 18 runs per shape, with the build without the cookie
readings and the build with them run alternately under the same load (load
average 11 to 13): the dearest shape costs 100.7 ms on the shipped host,
where the dearest costs 64.3 ms without the readings. The largest ratio is a
jar of space-separated unquoted values, 47.2 ms against 7.1 ms. Lane 1 alone
stays under 7 ms and at most 142,017 bytes of its 256 KiB budget. The `ARGS_GET`
and cookie copies are head values, so the head memo (§2.3) has the rules read
them once per request, not once per window. A query or cookie stuffed with
escapes reaches the Lane 1 header scan budget sooner and is refused with 431
`LANE1-001`, which is the intended bound.

**Cookie residuals (B107).** Werkzeug 1.0 also unquotes a quoted cookie
*name*: Lane 1 reads it in `cookie(escapes-decoded)`, the CRS reads names
raw. Several `Cookie` lines are not a residual: the gateway forwards them as
the one line it inspected (`gateway::context::joined_cookie_lines`), so no
origin server joins them with `,`. WebOb's quoted-value pattern,
`"(?:\\"|.)*?"`, reads a quoted value that ends in an escaped backslash past
its closing quote, up to the next quote no backslash precedes. R2 does not
take that reading, because it would block ordinary jars at paranoia level 1.
The CRS reads such a value up to its closing quote, as the other parsers do,
and Lane 1 reads WebOb's whole value in `cookie(escapes-decoded)`. On a host
with the CRS alone, a payload that only that WebOb reading assembles is not
read decoded. At paranoia level 2 the copies add CRS-942200 contributions on
`SimpleCookie`-quoted text holding `\054` or `\073` and on quoted JSON
values, each already blocked at level 2 by the raw value; no level 2 verdict
changes.

**Not copied.** Parameter and cookie names and header values (neither lane),
`XML:/*`, and the `REQUEST_BODY` of a body no processor parses (Lane 1 reads
that body's raw copy unescaped). Lane 1 unescapes a value decoded once, as an
origin decodes it, and decodes no body but a form first: a second decode, or a
decode of a JSON or text body, reads a `+` as a space, which next to an
unescaped line break turns ordinary code into a command line. Exactly one
unescape: an origin that unescapes a value twice reads `\\u0027` as `'`.
Lane 1 reads a multipart body's fields through the members copy in every
window (§2.2), so their unescaped copy covers a multipart body of any size; a
multipart body within `lane1.max_body_bytes` is read through the raw body's
unescaped copy too.

---

## 3. Queues and background sinks

No `unbounded_channel` exists anywhere in `crates/`. Every hot-path sink uses
`try_send` and **never applies backpressure to the request path** — a saturated
sink drops records rather than slowing traffic. That is the right trade, and it
means queue saturation is an *observability* incident, not an availability one.

| Sink | Capacity | Overflow | Counted? | Tunable |
|---|---|---|---|---|
| **`attack_logs` writes** (`detection_sink.rs:76`) | 4 096 | drop | yes, metric + WARN every 30 s | no |
| **`security_events` writes** (`detection_sink.rs:83`) | 4 096 | drop | yes, metric + WARN every 30 s | no |
| audit log (`audit_log.rs:74`) | 4 096 | drop | yes, `AuditLogSink::dropped()`, WARN every 30 s | no |
| semantic observations (`semantic_sink.rs:41`) | 4 096 | drop | yes | no |
| semantic events (`semantic_sink.rs:45`) | 4 096 | drop | yes | no |
| notification bus (`waf-common/src/notify.rs:37`) | 1 024 | drop | yes | **`notifications.queue_capacity`** |
| community reporter (`community/reporter.rs:122`) | `max(batch×16, 1024)` | drop | yes | `community.batch_size` |
| DB event broadcast (`waf-storage/src/db.rs:38`) | 1 024 | lag → silent loss | **no** | no |
| cluster peer channel (`waf-cluster/src/lib.rs:197`) | 256 | drop | **no, and not logged** | no |
| rules hot-reload (`rules/hot_reload.rs:33`) | **unbounded** (`std::sync::mpsc`) | — | — | debounced by `rules.reload_debounce_ms` = 500 |

Notes an operator needs:

* **The two detection-write queues are the ones that matter most.** They are
  the only sinks whose overflow discards a record of an *enforced* block, so a
  non-zero rate on
  `prxwaf_budget_events_total{subsystem="queue", limit="attack_log"|"security_event"}`
  means the WAF is protecting traffic it can no longer prove it protected. They
  exist because the path used to be unbounded — one detached task per detection
  — which `tests/perf/results/soak/` measured at 10.4 GiB of RSS growth per
  minute under a flood, with the attacker choosing the slope. §8 lists every
  queue's exported label pair.
* **Cluster broadcast drops are silent and uncounted**
  (`crates/waf-cluster/src/node.rs:314-320`). Heartbeats and election messages
  are broadcast through the same 256-slot channel, so a congested peer link is
  invisible *and* can contribute to spurious elections.
* The rules hot-reload channel is the only unbounded one. Its feed is local
  inotify events on the rules directory, not request traffic, so it is not
  attacker-reachable from the network — but a process with write access to
  `rules/` can grow it.
* **Cluster event batching awaits** (`waf-cluster/src/sync/events.rs:94`) and the
  admin API forward path awaits (`cluster_forward.rs:123-125`). These are real
  backpressure, but on background sync and the *admin* API — not the proxy data
  path.

---

## 4. Caches and per-IP state

### 4.1 Response cache

`crates/gateway/src/cache.rs:168-212`. Config: `cache.max_size_mb = 256`,
`default_ttl_secs = 60`, `max_ttl_secs = 3600`.

**The byte budget is enforced.** The moka cache is built with
`.max_capacity(max_size_mb × 1 MiB)` and a `weigher`, so each entry is charged
the memory it actually holds — body + headers + cache key + a fixed 256 B of
per-entry bookkeeping (`entry_weight`, `cache.rs:73-85`) — and moka evicts until
the total is inside the budget. The weight is computed once at insert and stored
on the entry, so the weigher on moka's bookkeeping path is a `u32` field read,
not a walk over the headers.

Worst case for the shipped default is therefore **~256 MiB** of cached response
bodies. Measured on a live node (real origin, `oha` driving distinct URLs,
`max_size_mb = 256`, RSS summed over the Pingora process tree):

| workload | before | after |
|---|---|---|
| 8 000 × 1 MiB distinct (8 GiB unique) | **4 510 MiB** RSS, 4 096 entries | **458 MiB** RSS, 255 entries |
| 60 000 req × 64 KiB over 100 k URLs | — | **321 MiB** RSS, 4 060 entries |

In both post-fix runs `bytes_used` settled just inside the budget — 267 533 760
and 268 406 600 bytes against `max_bytes` 268 435 456 — and never above it. The
RSS above the 256 MiB of cache is the ~56 MiB process baseline plus per-request
body buffers and allocator retention.

The pre-fix 4 096 entries is exactly `max_size_mb × 16`: proof the number was an
entry count. At 1 MiB per response that is 4 GiB of cache for a "256 MiB"
setting, on a node an operator sized for 256 MiB.

> **Changed in this version.** This used to be `.max_capacity(max_size_mb * 16)`
> — an **entry count**, no weigher, so every response counted as 1 regardless of
> size. With the same defaults that was 4 096 entries × the 8 MiB
> `CACHE_BODY_LIMIT` = **~32 GiB** against a nominal 256 MiB. If you had
> compensated by setting `max_size_mb` low, raise it: the number is now literal
> megabytes, and the old advice to treat it as "entries ÷ 16" no longer applies.

Two per-entry bounds apply, and both **refuse** an oversized response — it is
streamed through un-cached, never truncated and stored:

* `CACHE_BODY_LIMIT = 8 MiB` (`crates/gateway/src/context.rs:445`) — the
  per-request accumulation bound, independent of the cache budget.
* `max_size_mb / 16` (`MAX_ENTRY_FRACTION`, `cache.rs:59`) — no single entry may
  take more than 1/16 of the budget, so the cache always holds ≥16 entries and
  one large object cannot evict the entire working set. At the default that is
  16 MiB, i.e. *above* the 8 MiB body limit, so **at defaults this cap never
  binds** and hit rate is unchanged. It only starts refusing below
  `max_size_mb = 128`. Refusals are counted as `oversize_rejects`.

`GET /api/cache/stats` reports `bytes_used` against `max_bytes`, plus
`max_entry_bytes`, `evictions` and `oversize_rejects` — the byte figures are
settled (moka's pending write buffer is drained first), not approximate.

The cache key includes path, query and `Accept-Encoding`
(`cache.rs:240-252`), all attacker-controlled. Cache-busting query strings let
an unauthenticated client churn the whole entry set — bounded, so not a leak,
but a trivially triggerable cache-flush. The rails that do hold: only 2xx is
cached (`:277`), never with `Set-Cookie` (`:287-290`), and the request must
carry neither `Authorization` nor `Cookie` (`proxy.rs:177`).

### 4.2 CrowdSec decision cache — unbounded

`crates/waf-engine/src/crowdsec/cache.rs:37-39` — three plain `DashMap`/`Vec`
stores with **no entry cap and no LRU**. The only bound is TTL expiry, swept
every 5 minutes (`crowdsec/sync.rs:54`).

Keys come from the CrowdSec LAPI, not from request traffic, so this is not
attacker-controlled from the network — but it *is* unbounded, and a
misconfigured or compromised LAPI returning millions of decisions grows it
without limit.

Separately, `range_decisions` is a `Vec` scanned **linearly on every request**
under a read lock (`cache.rs:58-66`). A large CIDR decision set becomes a
per-request O(n) cost on the hot path. If you run CrowdSec with range
decisions, this is the term that grows with your decision count.

### 4.3 Per-IP rate-limit state

| Store | Cap | TTL | Key | Where |
|---|---|---|---|---|
| CC defense | 100 000 | 10 min | `(host_code, client_ip)` — **attacker-controlled** | `checks/cc.rs:11,14` |
| Admin API limiter | 50 000 | 10 min | client IP | `waf-api/src/security.rs:60,65` |
| Login limiter | 50 000 | 10 min | client IP | second instance, `crates/prx-waf/src/main.rs:2103` |
| Notification limiter | 4 096 | 24 h | admin-derived | `waf-api/src/notifications.rs:49,52` |

**The caps on the first three are enforced only by a once-per-minute background
task, not at insert.** Insertion is a bare `entry().or_insert_with(...)`
(`cc.rs:117`) with no length check, so between ticks an IP-rotating flood grows
the map past its nominal cap. With IPv6 the supply of unique keys is effectively
unlimited and the window is 60 seconds each cycle. The bound is an *average*,
not a *maximum*.

Worse, the eviction path is itself load-amplifying: `cc.rs:78-83` collects every
key into a `Vec` and sorts it — an O(n log n) full-map allocation, executed once
a minute, precisely when the map is at its largest. An attacker who inflates the
map is also choosing when the most expensive operation runs.

Only the notification limiter enforces its cap at insert
(`notifications.rs:76-81`), which is the shape the others should have.

---

## 5. Timeouts and concurrency

### 5.1 Upstream timeouts — configurable, off by default

Pingora arms no upstream timer of its own. `PeerOptions::new()` leaves
`connection_timeout`, `total_connection_timeout`, `read_timeout`,
`write_timeout` and `idle_timeout` all `None`
(`pingora-core-0.9.0/src/upstreams/peer.rs:574-581`), and `None` means *no
timeout*. The proxy used to accept those defaults silently.

There is now a config key per stage —
**`[proxy.upstream_timeouts]`**, `crates/waf-common/src/config.rs:767-838` —
applied to both peers built in `upstream_peer`
(`crates/gateway/src/proxy.rs:426` load-balanced, `:440` single backend) by
`UpstreamTimeouts::apply` (`crates/gateway/src/upstream_timeout.rs:81-97`).

| Key | Bounds | `PeerOptions` field |
|---|---|---|
| `connect_ms` | one TCP connect attempt | `connection_timeout` |
| `total_connect_ms` | TCP + TLS handshake, all attempts | `total_connection_timeout` |
| `read_ms` | **inactivity** between upstream reads | `read_timeout` |
| `write_ms` | inactivity between upstream writes | `write_timeout` |
| `idle_ms` | keep-alive residency in the connection pool | `idle_timeout` |
| `stream_exempt` | skip `read_ms`/`write_ms` for `Upgrade` / SSE requests | — (this proxy's own) |

**Every one defaults to `0` = unlimited, which is the historical behaviour and
is preserved exactly.** With nothing configured `apply` returns before writing
anything (`upstream_timeout.rs:82-84`), so the peer carries Pingora's own
`None`s and the request path costs one boolean test. Nothing is logged either;
a non-zero setting announces itself at startup (`crates/prx-waf/src/main.rs:1935-1940`)
so an operator can confirm from the log which stages are armed.

**So the gap is closed only for operators who close it.** Left at the defaults,
a slow or black-holed upstream still pins proxy connections indefinitely, and
that still compounds with the finite worker-thread pool of §5.3 — a larger pool
raises the number of stalled upstreams needed to wedge the data plane without
bounding it.

Measured end-to-end (debug build, real proxy + Postgres, a scripted upstream
that stalls on demand; each figure includes ~0.5 s of fixed WAF processing in
this build):

| upstream behaviour | defaults (no keys set) | `connect_ms=1000, read_ms=2000` |
|---|---|---|
| responds after 10 s | **200 in 10.51 s** | **502 in 2.57 s** (`ReadTimedout`) |
| responds after 0.5 s | 200 in 0.51 s | 200 in 0.51 s |
| black-holed IP (`10.255.255.1`) | never returned; client abandoned at **25.0 s** | **502 in 1.56 s** (`ConnectTimedout`) |
| SSE, 8 s between events | 200, both events, 16.0 s | **cut at 2.02 s, zero events delivered** |

Each expiry writes one `WARN` at target `waf.upstream_timeout`
(`crates/gateway/src/proxy.rs:948-965`) naming the stage, the peer and the
configured values, alongside Pingora's own `Fail to proxy` `ERROR`. The client
gets a 502; nothing hangs and nothing panics.

**`read_ms` is an inactivity timer, and it is the one that breaks things.** It
is re-armed on every read, so it never trips on a slow-but-steady response and
always trips on a stalled one — including a stream that is idle *by design*.
Pingora applies the peer's read/write timeouts to upgraded connections too:
`proxy_h1.rs:39-40` copies them onto the upstream session before the upgrade is
known, and they then govern the post-101 WebSocket frames as well. The SSE row
above is that fact, measured: `read_ms = 2000` against an 8-second event gap
killed the stream at 2.02 s with zero events delivered.

`stream_exempt = true` is the escape hatch: a request carrying `Upgrade` or
`Accept: text/event-stream` skips `read_ms`/`write_ms` (only those two —
connection setup and pool residency stay bounded). Measured with it on, same
2 s read timeout: the 8-second-gap SSE feed completed both events in 16.6 s,
and an `Upgrade: websocket` request survived an 8-second idle stream, while an
ordinary request to the 10-second upstream was still cut at 2.03 s.

**It ships off because the predicate is client-controlled.** Both signals are
request headers. Measured: with `stream_exempt = true`, the same 10-second
upstream that returns `502 in 2.03 s` for `Accept: text/html` returns
**`200 in 10.01 s` for `Accept: text/event-stream`** — one header, and the
caller has exempted itself from the bound. Prefer sizing `read_ms` above your
stream's heartbeat interval; reach for `stream_exempt` only when you cannot,
and understand that it reopens this section's DoS surface to anyone who asks
for it by name.

**A connection does not stall in the proxy relay because one endpoint stops
reading while its own write is blocked.** For HTTP/1.1 (WebSocket included) and
HTTP/2 clients, the request and the response are relayed independently: the
gateway goes on reading a side while a write to that side is blocked, until its
buffers for that direction are full (about 640 KiB towards the client and
450 KiB towards the origin). Each direction then waits for its own receiver
only, so the proxy adds only bounded buffering rather than cross-direction
blocking. Two endpoints that both write and never read still block each other,
and an endpoint that stops reading while more bytes arrive than its OS TCP
receive-buffer limit allows (such as Linux `net.ipv4.tcp_rmem`) can still wedge
at the kernel TCP layer with or without the gateway. That wait has no bound
towards the client. Towards the origin `write_ms` bounds it; on an upgraded
connection its expiry closes the connection and writes the `WARN` above,
because the bytes that were not written are lost.

Scope is **global**, not per-host. The precise answer is per-host — a 2-second
`read_ms` for an API backend and none for an SSE backend — but host records live
in the database and the admin UI, so that is a schema and interface change;
the global knob is what exists today.

**The HTTP/3 path honours the same block**, with two documented divergences.
The H3 forwarder does not go through Pingora — it dials the upstream with
`reqwest` (`crates/gateway/src/http3.rs`), which exposes a smaller set of
timers. `UpstreamTimeouts::apply_to_reqwest`
(`crates/gateway/src/upstream_timeout.rs`) does the mapping, and the resolved
value reaches the H3 runtime from the same
`gateway::UpstreamTimeouts::from_config(&config.proxy.upstream_timeouts)` the
Pingora path uses (`crates/prx-waf/src/main.rs`, H3 spawn block).

| Key | reqwest | Fidelity |
|---|---|---|
| `total_connect_ms` | `connect_timeout` | **Exact.** reqwest wraps the whole connector — DNS + TCP + TLS — in one `TimeoutLayer` (`reqwest-0.13.4/src/connect.rs:141-155`), which is what `total_connection_timeout` means. |
| `connect_ms` | `connect_timeout`, **only when `total_connect_ms` is `0`** | **Approximate, in the strict direction.** reqwest has no per-TCP-attempt timer, so in the fallback `connect_ms` also covers DNS and TLS. When both keys are set `total_connect_ms` wins; taking the minimum was rejected because `connect_ms=1s, total_connect_ms=5s` authorises five seconds of setup and cutting at one would break a slow-TLS origin the operator explicitly allowed for. |
| `read_ms` | `read_timeout` | **Exact.** Per-read, re-armed on success — the same inactivity semantics as Pingora's. |
| `write_ms` | — | **Refused with HTTP/3 enabled.** reqwest 0.13 has no write timeout, on `ClientBuilder` or `RequestBuilder`, so the config fails to load (`AppConfig::validate`) instead of bounding HTTP/1.1 and h2 and not HTTP/3. See [protocol-matrix.md](protocol-matrix.md). |
| `idle_ms` | `pool_idle_timeout` | **Exact when set — but `0` is not "unlimited" here.** See below. |
| `stream_exempt` | a second client | Applies to `read_ms` only; there is no write timer to exempt. |

**`idle_ms = 0` deliberately leaves reqwest's own default in place.**
`connect_timeout`, `timeout` and `read_timeout` all default to `None`
(`reqwest-0.13.4/src/async_impl/client.rs:1444/1456/1469`), so not setting them
reproduces the historical behaviour exactly. `pool_idle_timeout` is the one
exception: its default is **90 seconds** (`.../client.rs:1492-1499`), not
unlimited. Calling `.pool_idle_timeout(None)` so that `0` could mean
"unlimited" would therefore *change* H3 behaviour in the name of preserving it.
`0` means "reqwest's 90 s default", which is what H3 has always done; only a
non-zero `idle_ms` moves it.

**`stream_exempt` needs two clients** because reqwest's read timeout is a
per-*client* setting while the exemption is a per-*request* decision. H3
therefore builds a second, read-unbounded client — but only when the exemption
could change something (`stream_exempt` on **and** `read_ms` set), so the
shipped default still constructs exactly one client, as before. Both planes
answer "is this streaming?" with the same predicate
(`upstream_timeout::headers_are_streaming`), so they cannot drift.

An H3 expiry writes one `WARN` at target `waf.upstream_timeout` — the same
target the Pingora path uses — and the client gets a 502. This covers both the
send phase and a `read_ms` expiry part-way through the response body; the latter
previously dropped the H3 stream with no response at all.

**Left at the defaults, H3 is exactly as unbounded as it always was.**
`apply_to_reqwest` returns the builder untouched when nothing is configured.

### 5.2 Timeouts that do exist

| What | Value | On expiry | Tunable |
|---|---|---|---|
| Upstream connect / total-connect / read / write / idle (HTTP/1.1 + HTTP/2) | **none** (0 = unlimited) | 502 + `WARN waf.upstream_timeout` | `proxy.upstream_timeouts.*` (§5.1) |
| Upstream connect / read / idle (**HTTP/3**) | **none**, except a 90 s reqwest connection-pool idle default | 502 + `WARN waf.upstream_timeout` | same block; `write_ms` refused with HTTP/3 on (§5.1) |
| CrowdSec AppSec (**on the request path**) | 500 ms | `Unavailable` → `appsec_failure_action`, default **allow** (fail-open) | `crowdsec.appsec_timeout_ms` |
| CrowdSec LAPI client (background) | 10 s | poll retried at the same cadence | no |
| CrowdSec mirror restore at startup | 10 s | start with empty cache (fail-open), logged | no |
| Backend health check | 5 s connect, 10 s poll | backend removed from pool; if the pool drains, falls through to the configured upstream | no |
| Response withhold flush | 100 ms | partial body released | env `PRXWAF_RESPONSE_INSPECT_FLUSH_MS` |
| Rule download | 30 s / 10 s connect | load fails, existing rules retained | no |
| IP feed fetch | 60 s / 10 s connect, 50 MiB cap | feed skipped this cycle | interval only |
| Notification webhook / SMTP | 10 s | delivery recorded failed | no |
| ACME order / download polls | 60 s deadline each | order abandoned, status written | no |
| Cluster election | 150–300 ms randomised | re-election | `cluster.election.*` |

**The AppSec timeout is the one to plan around**: it is awaited inline on every
request (`crates/waf-engine/src/engine.rs:430`). A wedged AppSec engine adds up
to 500 ms to *all* traffic, and with the default `allow` fallback the requests
are then let through unexamined. Set `appsec_timeout_ms` against your latency
budget, not against AppSec's typical response time.

### 5.3 Concurrency — the throughput ceiling

`crates/prx-waf/src/main.rs` used to call `Server::new(None)`, so Pingora fell
back to `ServerConf::default()`, which sets **`threads: 1`**
(`pingora-core-0.9.0/src/server/configuration/mod.rs:236`), and the proxy
service was added with a bare `add_tcp` and no thread override. The data path
therefore ran on a single worker thread on every machine, with no configuration
key to change it: measured under saturation, the process held 13 OS threads and
consumed **0.99 cores** on a 16-core host.

**`[proxy] worker_threads` now sizes it** (`crates/waf-common/src/config.rs`,
resolved by `ProxyConfig::worker_thread_plan`, written onto `ServerConf::threads`
in `main.rs`). Unset — the shipped default — it follows
`std::thread::available_parallelism`, i.e. the cgroup CPU quota and CPU affinity
mask this process actually has, not the host's core count; `0` says that
explicitly; `N > 0` fixes it. The effective count and its origin are logged at
startup, and a single-threaded data plane on a wider host is a startup `WARN`.

[`tests/perf/RESULTS.md`](../tests/perf/RESULTS.md) has now been re-recorded on
the shipped default and its tables are multi-threaded throughout. On four
Pingora workers pinned to CPUs 0–3 the process consumes **3.88 cores** against
0.99 single-threaded, and proxy-only throughput on a small GET goes from 24,987
to 58,078 rps. The gain is real and **sublinear**, and part of the reason is
already visible in the CPU column rather than needing to be guessed at:
per-request cost rises from 40 to 67 µs, so the multi-threaded runtime costs
roughly **+68% CPU per request**. How much of the remaining shortfall is SMT —
CPUs 0–3 are two physical cores, not four — and how much is contention has
**not** been separated; the controlled `worker_threads` = 1 / 2 / 4 sweep is
listed there under what was not measured.

One consequence of the wider data plane is not an improvement, and §4 of that
page now carries it: because blocked requests are generated 2–3× faster while
the 20-connection database pool behind them did not change, ten seconds of
attack traffic now grows the process to **~4 GiB** where the single-threaded
measurement recorded 420–750 MiB.

Two consequences survive the change. The count is still **static** — there is no
autoscaling, so a machine that grows CPUs needs a restart to use them — and
every per-thread stall (§5.1: an upstream that accepts and goes silent) still
consumes one of exactly `worker_threads` slots. A bigger data plane raises the
number of connections needed to wedge it; it does not bound them.

There is likewise **no configurable connection-concurrency limit** for the proxy
listener, and no `quinn::TransportConfig` for HTTP/3 — no `max_idle_timeout`,
no `max_concurrent_bidi_streams`, no `receive_window`. The HTTP/3 frames h3
holds are bounded by the request head limit (§1.1); the number of streams per
connection and the flow-control windows are still quinn's defaults. HTTP/3 sets
`max_early_data_size = 0` (`build_tls_config` in `crates/gateway/src/http3.rs`),
so 0-RTT early data is off: a client always completes the handshake before its
first request, and no early-data request can be replayed to the origin.

Database pool: `storage.max_connections = 20`
(`configs/default.toml:10`).

### 5.4 Retry and backoff

* Cluster transport reconnect: exponential 500 ms → 30 s, resets on success
  (`waf-cluster/src/transport/client.rs:22,24,148-162`). **No jitter** — workers
  that lose the main simultaneously retry in lockstep.
* **CrowdSec LAPI poll has no backoff**: a down LAPI is retried every
  `update_frequency_secs` (default 10 s) forever
  (`crowdsec/sync.rs:53,197-200`), each attempt carrying a 10 s client timeout,
  so attempts can overlap.
* Community blocklist and IP feeds: fixed interval, no backoff. A community
  server returning perpetually mismatched versions makes every cycle a full
  re-pull, up to the 8 MiB response cap
  (`community/blocklist.rs:498-508`, `:23`).
* Upstream: Pingora's own retry, kept at its default policy. An idempotent
  request whose upstream connection failed is retried when Pingora still
  holds its whole body (at most 64 KiB), up to 16 attempts in all
  (`ServerConf::max_retries`, default 16, unchanged by prx-waf). Each retry
  replays and re-scans at most 64 KiB, so the worst case is under 1 MiB of
  extra scanning and 16 upstream connections per request (§1.2). No backoff
  between attempts.

---

## 6. Dimensions with no bound

These are gaps, listed so nobody has to discover them during an incident. They
are recorded here as findings; none has been changed by this document.

1. ~~**No upstream connect/read/write timeout.** No config key exists.~~
   **Now configurable, still off by default** (§5.1). `[proxy.upstream_timeouts]`
   bounds connect / total-connect / read / write / idle, each `0` = unlimited and
   all five `0` as shipped — so an install that does not set them keeps the
   unbounded behaviour verbatim, and this stays the most consequential entry on
   the list for everyone who leaves it alone. Turning `read_ms` on cuts idle
   streams (SSE, WebSocket) unless `stream_exempt` is also on, which is itself
   opt-out-able by any client that sends the right header. Read §5.1 before
   setting a value.
2. ~~**HTTP/3 upstream client has no timeout at all.**~~ **Now covered by the
   same `[proxy.upstream_timeouts]`** (§5.1), and so it inherits entry 1's
   caveat: off by default, therefore still unbounded for anyone who leaves it
   alone. One residual difference is specific to H3 even when the block *is*
   set: `idle_ms = 0` means reqwest's 90 s pool default rather than unlimited.
   `write_ms` has no reqwest equivalent, so it is refused at config load while
   HTTP/3 is enabled.
3. ~~**Proxy is single-threaded and not configurable** (§5.3).~~ **Now sized by
   `[proxy] worker_threads`**, defaulting to the CPUs the process may use
   (§5.3). The count is static — chosen at startup, never adjusted — and each
   thread is still individually stallable by a silent upstream (§5.1).
4. **No proxy connection-concurrency limit**, and no QUIC transport config
   (§5.3).
5. **Response cache byte budget is not enforced** — nominal 256 MB, worst case
   ~32 GiB (§4.1).
6. **CrowdSec decision cache is unbounded**, with an O(n) linear CIDR scan per
   request (§4.2).
7. **Per-IP rate-limit maps are capped only once per minute**, and the
   enforcement is an O(n log n) full-map sort (§4.3).
8. **No regex compile-size, DFA-size or match timeout anywhere.** Every regex is
   built with a bare `Regex::new` — 15 call sites — so the `regex` crate's
   implicit 10 MB default applies and was never chosen. Operator-supplied custom
   rule patterns are compiled with no complexity or length cap
   (`crates/waf-engine/src/rules/engine.rs:393-395`). The `regex` crate is
   linear-time, so runtime is bounded by input size (§2), but compile-time
   memory is not bounded by anything deliberate.
9. **No cap on the total number of distinct header names.** The per-name limits
   in §1.1 are the only header bounds; `fold_request_headers`
   (`context.rs:73`) iterates every entry with no counter.
10. **No URI/path length limit and no 414 path.** No cap found in
    `crates/gateway/` or `crates/waf-engine/`.
11. **No query-string length or parameter-count cap at the gateway.** Bounded
    only downstream by `max_field_input_bytes` (16 KiB/field) and the folding
    `MAX_FORM_ARGS = 256`.
12. **No multipart part-payload, part-name or filename length caps** — bounded
    only transitively by the 64 KiB window the parser is handed.
13. ~~**`crowdsec.fallback_action` is documented and parsed but never read by
    the bouncer.**~~ **Fixed.** The bouncer check was a pure cache lookup whose
    `Option<DetectionResult>` could not distinguish "this IP is clean" from "I
    never got the ban list", so there was nothing for the setting to be applied
    to. It is now wired: the sync task publishes a degraded flag
    (`crates/waf-engine/src/crowdsec/health.rs`) that
    `CrowdSecChecker::fallback_for_miss`
    (`crates/waf-engine/src/crowdsec/checker.rs:57-71`) reads, and the engine
    applies `block` / `log` / `allow` at
    `crates/waf-engine/src/engine.rs:983-1010`. **Degraded means the cache is
    empty *and* LAPI could not be reached** — a pull that fails while decisions
    are still cached is stale, not blind, and deliberately does not trigger the
    fallback. The default is still `allow`, so nothing changes unless the
    setting is changed. `persist_decisions = true` remains the mitigation that
    keeps the cache populated in the first place, and is what keeps
    `fallback_action = "block"` from firing on every restart.
14. **`cluster.sync.events_queue_size` (default 10 000) is a dead knob** —
    declared at `crates/waf-common/src/config.rs:1499`, never read. The
    documented "drop oldest past this bound" behaviour does not exist.
15. ~~**Queue drop counters are log-only, never exported as metrics** (§3).~~
    **Fixed.** Every drop in §3 now increments
    `prxwaf_budget_events_total{subsystem="queue"}`, including the cluster peer
    channel, which was neither counted nor logged. See §8 for the full mapping.
16. **`SpentTokenRegistry` capacity is unverified** — no non-test caller of
    `SpentTokenRegistry::new` (`waf-cluster/src/crypto/token.rs:181`) was found,
    so its live capacity could not be established from source.

---

## 8. Every limit, and the counter that says it bound

The tables above answer "what happens when an attacker reaches this". This one
answers the operator's next question: **how do I know it happened?**

All of these are the same metric family. The label pair identifies the limit:

```
prxwaf_budget_events_total{subsystem="...", limit="..."}
```

The mapping is deliberately **total** — the enum that drives the exposition is
this table, so a limit that grows an exceed behaviour and gains no counter is
visible in a diff. See [`docs/metrics.md`](metrics.md) for the endpoint, the
cardinality budget and the rest of what is exported.

### The limits that reject (§1.1)

| Limit | Behaviour | `subsystem` | `limit` |
|---|---|---|---|
| `MAX_HEADER_VALUES_PER_NAME` (431) | reject | `request_headers` | `values_per_name` |
| `MAX_FOLDED_HEADER_BYTES` (431) | reject | `request_headers` | `folded_bytes` |
| Duplicate `Host` (400) | reject | `request_headers` | `duplicate_host` |
| Authority contradicts `Host` (400) | reject | `request_headers` | `contradicted_authority` |
| Request target neither origin-form nor absolute-form (400) | reject | `request_headers` | `unsupported_request_target` |
| Upstream `101` that does not complete the client's WebSocket handshake, or is not HTTP/1.1 answering HTTP/1.1 (502) | reject | `upstream_response` | `unverified_upgrade` |

Since Pingora 0.9 parses absolute-form request targets (`GET http://host/x
HTTP/1.1`), the two rows above are the refusals of one rule set that also
routes: `Host` alone routes, an absolute-form authority alone routes, a
byte-unequal pair is refused (Pingora refuses it first, in `read_request`; the
WAF's row is defence in depth and is pinned by unit test, since no request on
the wire reaches it today), and any other target form is refused. A routed
absolute-form request is rewritten to origin-form before it is written to the
origin, and the upstream request is given `Host` = the routed authority when
the client sent none, so the origin receives exactly the path the detectors
inspected (`crates/gateway/src/authority.rs`, `rewrite_absolute_form_to_origin`).
| `MAX_INSPECTED_BODY_BYTES`, `OVERFLOW=reject` (413) | reject | `request_body` | `inspect_ceiling_reject` |
| `MAX_INSPECTED_BODY_BYTES`, `OVERFLOW=log` | **skip** | `request_body` | `inspect_ceiling_forward` |
| `MAX_H3_REQUEST_BODY` (413) | reject | `http3_body` | `buffer_ceiling` |

The `OVERFLOW=log` row is the one this section existed to complain about: §1.1
recorded it as emitting a `warn!` and **no counter**, so an operator who had
chosen the fail-open posture could not alert on how much traffic was being
forwarded unscanned. They can now.

### Inspection windows (§1.2)

| Limit | Behaviour | `subsystem` | `limit` |
|---|---|---|---|
| `MAX_INSPECTED_RESPONSE_BYTES` | truncate | `response_body` | `inspect_ceiling` |

Latched, so one oversized response contributes one, not one per chunk.

`BODY_PREVIEW_LIMIT` / `BODY_WINDOW_OVERLAP` / `RESPONSE_WINDOW_*` have no
counters and need none: they bound peak memory, not coverage, and cannot be
"exceeded" in a way that loses inspection.

### Parsers (§1.3)

| Limit | Behaviour | `subsystem` | `limit` |
|---|---|---|---|
| `MAX_BOUNDARY_LEN` | `BODY-200003` | `multipart` | `boundary_len` |
| `MAX_FORM_ARGS` members in one window | folded into one member | `multipart` | `parts` |
| `MAX_PART_HEADER_BYTES` | `BODY-200003` | `multipart` | `part_header_bytes` |
| `MAX_PART_HEADER_LINES` | `BODY-200003` | `multipart` | `part_header_lines` |
| custom-rule script sandbox (`MAX_SCRIPT_STRING_BYTES`, `MAX_SCRIPT_ARRAY_LEN`, `MAX_SCRIPT_MAP_LEN`, `MAX_SCRIPT_OPERATIONS`) or a script error the request data may cause | a Block, Challenge or Log rule matches (fail closed); an Allow rule does not | `custom_rule` | `script_failure` |
| custom-rule script missing name (function, arity, variable, property, data race) or non-boolean result | no match, as before | `custom_rule` | `script_failure` |
| rate-limit policy key table full (`max_keys`, default 10,000 per policy) | a refilled key, else the oldest, is evicted; it starts again with a full bucket | `rate_limit` | `key_evicted` |
| JSON syntax error inside the first value (routed) | fail-closed | `structured_body` | `json_syntax` |
| `JSON_MAX_DEPTH` (routed) | fail-closed | `structured_body` | `json_depth` |
| `charset` off the allowlist, given twice, or disagreeing with the bytes, or a JSON zero-byte pattern without a BOM or a UTF-16/32 `charset` (routed) | fail-closed | `structured_body` | `charset` |
| XML error | fail-closed | `structured_body` | `xml_syntax` |
| `XML_CARRY_MAX_BYTES` | fail-closed | `structured_body` | `xml_markup_bytes` |
| UTF-32 or EBCDIC XML, or a declared `encoding` off the allowlist, on every host that reads bodies | fail-closed | `structured_body` | `xml_encoding` |
| DOCTYPE declaring an entity or an attribute list, or naming an external subset, on every host that reads bodies | fail-closed | `structured_body` | `xml_entity` |
| bytes skipped between windows | fail-closed (routed) | `structured_body` | `window_desync` |
| any of the above with `uninspectable_body = "allow"` | forwarded | `structured_body` | `opt_out_allow` |
| syntax error or `JSON_MAX_DEPTH` in a sniffed JSON body, or any of the XML conditions in a sniffed XML body | text and literal extraction | `structured_body` | `sniffed_fallback` |
| RFC 8259 deviation in a routed JSON body | read, flagged | `structured_body` | `json_tolerated` |
| `MAX_JSON_ARGS` / `JSON_NAME_BYTES_PER_WINDOW` | rest of window folded | `crs_body_processor` | `json_args` |
| `MAX_XML_ATTRS` | rest of window folded | `crs_body_processor` | `xml_attrs` |
| `MAX_FORM_ARGS` | remainder folded anonymous | `crs_body_processor` | `form_args` |
| `MAX_EXTRACT_INPUT_BYTES` | extraction skipped | `lane2_extract` | `input_bytes` |
| `MAX_GRAPHQL_RAW_OPENS` | parse declined | `lane2_extract` | `graphql_raw_opens` |
| `AST_MAX_INPUT_BYTES`, `MAX_AST_NESTING`, `SHELL_AST_MAX_INPUT_BYTES`, `SHELL_MAX_NESTING_DEPTH`, `XSS_MAX_INPUT_BYTES`, `XSS_MAX_ELEMENTS`, `XSS_MAX_END_TAGS`, `XSS_MAX_ATTRIBUTES_PER_TAG`, `XSS_MAX_PARSE_WORK`, `XSS_MAX_NAME_CREATIONS`, `XSS_MAX_NAME_CREATIONS_PER_NAME` | detector declines the view; an XSS DOM parse that spends `XSS_MAX_PARSE_WORK`, or would pass either cap on the shared name table's updates (§1.3), is declined too, and when only its document reparse does, the fragment's findings stand | `lane2_detector` | `input_cap` |

`multipart/parts` counts the windows whose members past `MAX_FORM_ARGS` were
folded, not the 1000-part refusal; that refusal and `part_header_line_bytes`
record no budget event and show only as `BODY-200003` with their reason.

Two notes on the two rows that share a counter with something else.

`MAX_JSON_ARGS` and `JSON_NAME_BYTES_PER_WINDOW` share one counter: both fold
the rest of a window's leaves into one member, so names stop reaching
`ARGS_NAMES` while every value is still inspected. Each `structured_body`
reason counts requests, not windows: a request reports its first
uninspectable condition once.

The six Lane 2 detector caps share `lane2_detector/input_cap` and are
deliberately **not** counted as `degraded`. They are per-view: the lane still
scores that view from its other detectors, so the request is not blind. It is
still a view one detector never saw, which previously had no signal of any kind.

`MAX_DECODE_PASSES` (§1.3, decode loops) has **no counter**. The reason is not
that exhausting it costs nothing — §2.1 shows on Lane 2 that a payload wrapped
one layer past the cap is not weakly inspected but wholly missed, and Lane 1's
loop has the same shape at five passes. The reason is that Lane 1 has no
`degraded` channel and no per-request budget state to hang one on: its detectors
return a verdict, not an inspection record. Counting the refusal without being
able to mark the verdict would produce a number nobody could act on per request.
Stated here rather than left as an apparent gap; closing it means giving Lane 1
a degradation channel, which is a larger change than a counter.

`SCANNED_HEADERS` (§1.4) has no counter and cannot have one: it is a permanent
coverage boundary, not a threshold, so there is no moment at which it "binds".

### The configurable budgets (§2)

| Key | `subsystem` | `limit` |
|---|---|---|
| `max_fields_per_phase` | `lane2_budget` | `fields_per_phase` |
| `max_field_input_bytes` | `lane2_budget` | `field_input_bytes` |
| `max_ast_attempts_per_request` | `lane2_budget` | `ast_attempts` |
| `max_ast_input_bytes_total` | `lane2_budget` | `ast_input_bytes` |
| `max_html_parse_attempts_per_request` | `lane2_budget` | `html_parse_attempts` |
| `max_html_parse_input_bytes_total` | `lane2_budget` | `html_parse_input_bytes` |
| `max_views_per_field` | `lane2_budget` | `views_per_field` |
| `max_tokens_per_view` | `lane2_budget` | `tokens_per_view` |
| `max_decode_rounds` | `lane2_budget` | `decode_rounds` |
| `max_preprocess_output_bytes_total` | `lane2_budget` | `preprocess_output_bytes` |
| `max_header_field_input_bytes` | `lane2_budget` | `field_input_bytes` |
| `max_header_ast_attempts` | `lane2_budget` | `ast_attempts` |
| `max_header_html_parse_attempts` | `lane2_budget` | `html_parse_attempts` |
| `lane2_deadline_ms` | `lane2_budget` | `deadline_ms` |
| `lane2_header_deadline_ms` | `lane2_budget` | `header_deadline_ms` |
| `[content_security.body] max_data_bytes`, `over_data_limit = "refuse"` (413) | `request_body` | `data_limit_reject` |
| `[content_security.body] max_data_bytes`, `over_data_limit = "allow"` | `request_body` | `data_limit_forward` |
| `[content_security.lane1] max_body_bytes` | `lane1_body` | `max_body_bytes` |
| `[content_security.lane1] max_header_scan_bytes` | `lane1_header` | `max_header_scan_bytes` |
| `[content_security.lane1] deadline_ms` (+ `deadline_ms_per_mib`) | `lane1` | `deadline_ms` |
| `[owasp] body_deadline_ms` + `body_deadline_ms_per_mib` | `crs` | `body_deadline_ms` |
| the `charset` floor (§2.2, `BODY-CHARSET-001`), no key; on a `log_only` host a phase that logs a window first returns its decision, so a one-window request that another rule logs is neither logged nor counted by the floor | `request_body` | `charset` |

The three loop-enforced `lane2_budget` rows count **events**, not requests:
`tokens_per_view` counts views truncated, so a field whose four views each lose
tokens raises it four times; `views_per_field` counts refusals, so one field can
raise it several times; `decode_rounds` counts refusals too, at most one per
field that exhausts its rounds. The first two were added in `v0.2.91` and the
third in `v0.2.146`; before that they were the hole this table's earlier
revision described — enforced in the preprocessor's loops rather than through
`try_take_*`, so they narrowed inspection without setting `degraded` and without
a counter. §2.1 states what each one deliberately stays quiet about.

**Every configurable Lane 2 key is now counted.** The three header-scope caps
count under the labels of the request-wide caps they lower; the deadline and
its header slice each have a label of their own, counted once per request
(§2.1). Before the deadline, `max_decode_rounds` was the
last exception, on the argument that exhausting it leaves the field inspected
with a residual encoded layer rather than uninspected — the argument this section
still makes for `MAX_DECODE_PASSES` above, which has no `degraded` channel to
report through in any case. §2.1 has the payload that refutes it for Lane 2. The
other uncounted key this paragraph used to name, `max_list_items`, has been
removed from the config entirely (§2.1) — a metric could never be added to a
limit that did not exist.

Every row above also raises `prxwaf_degraded_requests_total`, which counts
**requests** while the rows above count **events**. Read the first for "how many
requests were partly uninspected" and the second for "which bound did it".
The two Lane 1 refusal rows and `data_limit_reject` are the exception: a
refusal is a decision, not a degrade. Each is counted once per request, and the
request is also counted under `prxwaf_detections_total{phase="owasp"}` as a
block, or as `log_only` in a `log_only` host, where a later body window that
still runs Lane 2 reports the request as degraded. `data_limit_forward` is a
degrade, counted once per request.

`lane1_body/max_body_bytes` counts **detector invocations**, not requests: one
opaque or multipart body over it contributes up to four per body window (four
detectors). Read it as a rate signal.

Next to these, `prxwaf_request_body_bytes_total{class}` counts the request-body
bytes read per class (`parsed`, `multipart_fields`, `multipart_files`, `text`,
`opaque`), each byte once, the 4 KiB window overlap excluded: the traffic to
size `max_data_bytes` from.

`crs/body_deadline_ms` is a refusal as well (§2.3): counted once per request,
and the request is also counted under `prxwaf_detections_total{phase="owasp"}`
as a block, or as `log_only` in a `log_only` host, where the CRS stops reading
its body and a later body window that still runs Lane 2 reports the request as
degraded.

### Queues and background sinks (§3)

| Sink | `subsystem` | `limit` |
|---|---|---|
| `attack_logs` writes | `queue` | `attack_log` |
| `security_events` writes | `queue` | `security_event` |
| audit log | `queue` | `audit_log` |
| semantic observations | `queue` | `semantic_observations` |
| semantic events | `queue` | `semantic_events` |
| notification bus | `queue` | `notifications` |
| community reporter | `queue` | `community_reporter` |
| cluster peer channel | `queue` | `cluster_peer` |

§3 said "all drop counters are log-only… If audit completeness matters to you,
this is the gap to close first", and the cluster peer channel was worse than
that: neither counted nor logged, so a congested peer link could contribute to a
spurious election without leaving a trace. All eight are now exported.

The first two rows are new, and they are the ones to alert on: they count
**enforced detections whose record was not written**. The request was still
blocked — an attacker gains nothing by filling this queue except the ability to
erase the evidence, which is exactly why it must not be silent. Alongside them,
`prxwaf_queue_depth{queue="attack_log"|"security_event"}` shows the backlog
before any of it is given up, and `prxwaf_db_pool` says whether the connection
pool is the reason.

The DB event broadcast (`waf-storage/src/db.rs`) is **not** counted. It is a
`tokio::sync::broadcast`, where loss is reported to the *receiver* as a lag
error rather than to the sender at send time; counting it correctly means
counting it in each subscriber, which is a different change.

The rules hot-reload channel is unbounded and has nothing to count.

### Caches (§4)

| Limit | `subsystem` | `limit` |
|---|---|---|
| per-entry admission cap (`CACHE_BODY_LIMIT`, `MAX_ENTRY_FRACTION`) | `response_cache` | `entry_bytes` |
| size-pressure eviction | `response_cache` | `total_bytes` |
| a client routing header forwarded under `[proxy] forward_client_host_headers = true` (the request bypasses the cache) | `response_cache` | `routing_header_bypass` |

The CrowdSec decision cache (§4.2) and the per-IP rate-limit maps (§4.3) have no
counters, because they have no bound to exceed — that is the finding, and it is
§6 entries 6 and 7. A metric cannot be added to a limit that does not exist.

### Timeouts and fail-open (§5)

| Event | `subsystem` | `limit` |
|---|---|---|
| upstream connect timeout | `upstream_timeout` | `connect` |
| upstream read timeout | `upstream_timeout` | `read` |
| upstream write timeout | `upstream_timeout` | `write` |
| `CrowdSec` `AppSec` did not answer in `appsec_timeout_ms` | `crowdsec` | `appsec_timeout` |
| `CrowdSec` bouncer blind → `fallback_action` applied | `crowdsec` | `decision_cache_blind` |

The `AppSec` row is the most consequential fail-open on the request path — the
500 ms deadline is awaited inline on every request, and the default `allow`
posture then forwards the request unexamined — and it previously had no signal
at all.

The remaining §5.2 timeouts (LAPI polls, health checks, rule downloads, IP feed
fetches, ACME polls, cluster elections) are background work whose failure does
not cost request-path coverage. They are not counted here.

### Not counted, and why

| §6 entry | Why there is no counter |
|---|---|
| 3, 4 — single-threaded proxy, no concurrency limit | fixed / no limit to exceed |
| 6 — unbounded CrowdSec cache | no bound |
| 7 — per-IP maps capped once a minute | the cap is an average, not an event |
| 8 — no regex compile-size or match timeout | no limit exists |
| 9 — no cap on distinct header names | no limit exists |
| 10, 11, 12 — no URI, query or multipart payload length caps | no limit exists |
| 14 — `cluster.sync.events_queue_size` is a dead knob | the behaviour does not exist |
| 16 — `SpentTokenRegistry` capacity unverified | no live caller |

---

## 7. Operator checklist

If you are deploying prx-waf, the short version:

1. **Put a timeout on the upstream — prx-waf ships with none.**
   `[proxy.upstream_timeouts]` now exists but every stage defaults to `0` =
   unlimited, so out of the box the proxy still waits forever (§5.1). Either set
   `connect_ms` / `total_connect_ms` (cheap, nothing legitimate takes seconds to
   connect) and a `read_ms` sized **above** your slowest legitimate response and
   above any SSE/WebSocket heartbeat interval — or give the upstream its own
   liveness discipline, a load balancer with connect/read timeouts in front of
   the origin or an origin that closes slow connections itself. `read_ms` cuts
   idle streams; `stream_exempt = true` spares them but hands the exemption to
   any client that sends `Accept: text/event-stream`.
2. **Size for one core of proxy throughput per process.** On a Ryzen 9 5900HX
   that is ~3,900 rps for a small GET and ~770 rps for a 1 KiB JSON POST
   ([`tests/perf/RESULTS.md`](../tests/perf/RESULTS.md)). Horizontal scaling
   (more processes / more nodes) is the only lever. Large bodies used to be far
   worse than that — 47 rps for a 64 KiB upload — which is what the bounds in
   item 7 now limit; if you raise them, size them against those figures. **Request-body size, not request rate, is what
   will exhaust you** — budget against your upload traffic, not your average
   RPS.
3. **`cache.max_size_mb` is literal megabytes** — set it to the memory you are
   willing to give cached responses and it will be respected (§4.1). It is no
   longer "entries ÷ 16"; if you had set it low to compensate for that, raise
   it. Watch `bytes_used` / `evictions` / `oversize_rejects` at
   `GET /api/cache/stats`. Or set `cache.enabled = false` if you have a CDN in
   front.
4. **Keep `persist_decisions = true`** — it is what stops a restart with a dead
   LAPI from serving with an empty decision cache. `crowdsec.fallback_action`
   now works too (`allow` by default), but treat `block` with care: it refuses
   *every* request whenever the cache is empty and LAPI is unreachable, which
   turns a CrowdSec outage into a site outage. `appsec_failure_action` is
   separate and also works.
5. **Decide the body-overflow posture deliberately.** The default (413) is
   fail-closed and correct for most deployments. `PRXWAF_BODY_INSPECT_OVERFLOW=log`
   is a decision to stop inspecting past 10 MiB.
6. **Know when a structured body is refused (§1.3).** JSON and XML bodies are
   inspected by CRS up to the body ceiling; there is no 64 KiB structured
   boundary any more. A JSON or XML body routed by its `Content-Type` that the
   scanner cannot fully inspect (a syntax error inside the document, nesting
   deeper than 512, a `charset` other than UTF-8, US-ASCII, UTF-16 or UTF-32
   (XML: ISO-8859-1 instead of UTF-32), a UTF-16 / UTF-32 JSON body with
   neither a byte-order mark nor a matching `charset`, UTF-32 or EBCDIC XML, an
   XML construct over 64 KiB, a DOCTYPE that declares an entity or an attribute
   list) is refused with `403`, rule
   `BODY-200002`. If legitimate clients send such bodies, set
   `[content_security] uninspectable_body = "allow"` (forwarded, counted and
   WARNed) or put the host in `log_only_mode` while you find them; watch
   `{subsystem="structured_body"}`. At paranoia 2 or higher, very large JSON
   arrays can score on their folded members (residual R6, §1.3).
7. **Know that request bodies are inspected up to 1 MiB of data, and refused
   above it (§2.2).** `[content_security.body] max_data_bytes = 1048576`: the
   four native detectors and the CRS read every byte of a JSON, XML, form or
   text body up to it, and a larger one is refused with `413`
   (`BODY-LIMIT-001`). Multipart file payloads, `opaque_types` bodies (images,
   archives, `application/octet-stream`, gRPC and protobuf, ...) and untyped
   bodies of a request other than a `POST` whose first window holds a NUL byte
   do not count; an untyped `POST` is read as a form, so clients that upload
   binary content should send a `Content-Type`. Before you upgrade:
   * **size it from traffic**: `prxwaf_request_body_bytes_total{class}` counts
     body bytes per class, and `{subsystem="request_body",limit=
     "data_limit_reject"}` counts the refusals. Raise it globally or per host
     (`defense_config.max_data_body_bytes`) for an application that posts larger
     data bodies;
   * **`over_data_limit = "allow"`** forwards such a body instead, with the
     native detectors stopped at the limit, the CRS reading on, and the request
     counted and marked `degraded`. It is the opt-out, not a tuning knob;
   * **the cost is bounded by the bytes read**: the Lane 1 deadline grows by
     `deadline_ms_per_mib` (240 ms) per MiB admitted, so a benign 1 MiB body
     (about 40 ms) is not refused for its size, and a body whose inspection
     turns super-linear still is.

   `[content_security.lane1] max_body_bytes = 65536` now applies only to what
   the native detectors read raw of an opaque or multipart body; `0` lifts it,
   under the deadline. The per-host `sqli` / `xss` toggles remain the blunter
   alternative — they remove the detector from *all* traffic.
8. **Alert on `prxwaf_budget_events_total`, not on log greps.** Every limit in
   this document that skips, truncates, degrades or drops now has a counter on
   `/metrics` (§8), including the queue drops that used to be visible only as a
   WARN every 30 seconds. The three worth a rule on day one are
   `{subsystem="request_body"}` (bodies refused or forwarded at the data
   limit), `{subsystem="lane1_body"}` (opaque and multipart bodies your four
   native detectors are not reading raw), `{subsystem="structured_body"}` (JSON and XML bodies refused, or
   forwarded under the opt-out, because they could not be inspected) and any
   `{subsystem="queue"}`
   (records you are losing). The endpoint is on by default on
   `127.0.0.1:9127`; see [`docs/metrics.md`](metrics.md).
9. **Expect memory to grow under attack, and budget in gigabytes.** Ten seconds
   of blocked traffic took the shipping posture from 106 MiB to **4,065 MiB** in
   measurement, because every block writes to the database and the pool behind
   those writes is 20 connections. This got an order of magnitude worse when the
   data plane went multi-threaded — the single-threaded measurement recorded
   420–750 MiB — since blocked requests are now produced 2–3× faster and the
   drain rate did not change. Where it settles is not established. Give the
   process a memory limit and alert on it.
