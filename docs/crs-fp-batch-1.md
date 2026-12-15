# CRS false positives and missed detections: batch 1

This is the first batch of differences between the converted OWASP CRS
(v4.25.0, `rules/owasp-crs/`) and upstream ModSecurity + CRS that are fixed one
by one, each with a benign sample that must pass and an attack sample that must
still be detected. It is a selection, not a promise of full compatibility: the
CRS regression gate (`tests/ftw/`, `tests/ftw/baseline.json`) records what is
still different, and the list at the end of this page says which of those are
the next candidates and which stay as they are on purpose.

## How the batch was chosen

The input is the per-test attribution of the CRS regression suite
(`tests/ftw/classify.py`) at paranoia levels 1 and 2 in both modes: `log`
(DetectionOnly, verdicts from the rule ids in the audit log) and `cloud`
(enforcing, verdicts from status codes). Over-blocks come first, because a
false positive costs every site that runs the CRS. Missed detections come next
when the miss is in the engine, not in the harness, and the fix is local.

Every candidate was replayed through the engine directly against the whole
corpus at PL1 and PL2 before and after its fix (each test's expected and
forbidden rule ids against the rules that contributed), and the batch was then
measured by a real run of `tests/ftw/run.sh` in the four CI jobs, set-diffed
per test id against the B62 CI reports. No test went from pass to fail in any
job.

| Job | Failed before | Failed after | Over-block | Missed detection |
|-----|--------------:|-------------:|-----------:|-----------------:|
| log PL1 | 1752 | 1724 | 25 → 0 | 46 → 43 |
| log PL2 | 783 | 749 | 31 → 0 | 90 → 87 |
| cloud PL1 | 1414 | 1387 | 93 → 68 | 102 → 100 |
| cloud PL2 | 890 | 857 | 241 → 210 | 119 → 117 |

## The fixes

### 1. An XML element or attribute name is not a value

**Tests:** 944100-11/12/15/16, 944110-11/12/15/16, 944120-6, -7, -23, -24, -40,
-41, -57, -58, -74, -75, -91, -92, -108, -109, -125, -126 (PL1), and 944210-6,
-7, -23, -24, -40, -41 (PL2). Every log-mode over-block at PL1 and PL2 but one.

The Java rules read `REQUEST_BODY|XML:/*|XML://@*` upstream. For a body that
`modsecurity.conf` rule 200000 hands to the XML processor, upstream's
`REQUEST_BODY` is empty: the body is read only as element text (`XML:/*`) and
attribute values (`XML://@*`). The engine kept the whole-body blob for these
rules, so `<java.lang.Runtime>foo</java.lang.Runtime>` and
`<xml java.lang.Runtime="foo"/>`, where the class name is a tag or attribute
*name*, were refused.

For a field that names `body` together with `xml_text` or `xml_attrs`, the
whole-body surface now stands aside when the XML processor parsed the body
cleanly (`StructuredWindow::xml_parsed`): the `Content-Type` routed it there
(not sniffing), it has no second reading, and no byte so far met an
uninspectable condition (syntax, encoding, entity declaration, carry cap,
window gap). Everything else keeps the blob: a body sniffed as XML, a typed
body the scanner could not read cleanly, and the rules that name `body`
without an XML surface (CRS-920 and CRS-931 read `REQUEST_BODY` alone).

- Benign (must pass): `<java.lang.Runtime>foo</java.lang.Runtime>`,
  `<xml java.lang.Runtime="foo"/>`, a `java.lang.ProcessBuilder` or
  `InvokerTransformer` element name, all as `application/xml`.
- Attack (must be refused): `<xml>java.lang.Runtime</xml>` and
  `<xml attr="java.lang.Runtime"/>` (CRS-944100), the `invokertransformer`
  class as element text (CRS-944120), and the name-only sample as
  `text/plain` or untyped (the blob still applies).

Element and attribute names are not inspected by these rules, exactly as
upstream; an origin that dispatches on element names (an XStream-style
deserializer) is covered by the element text and attribute values the payload
needs to carry.

### 2. A plain path is no target of the XSS keyword rules

**Test:** 941180-7.

Upstream rule 941010 (`pass,nolog`, so never converted as a rule) runs
`ctl:ruleRemoveTargetByTag=xss-perf-disable;REQUEST_FILENAME` when the path
passes `@validateByteRange 20,45-47,48-57,65-90,95,97-122`: letters, digits,
`-./_` and the control byte 0x14. All 33 rules tagged `xss-perf-disable` read
`REQUEST_FILENAME`, so `/get/javascript-manual/document.cookie` was refused by
CRS-941180 here and allowed upstream.

The converter now maps `REQUEST_FILENAME` of a rule tagged `xss-perf-disable`
to the new field `path_xss` (`rules/tools/modsec2yaml.py`), and the engine
reads that surface only when the decoded path holds a byte outside the range
(`Surfaces::PATH_XSS`). The 32 converted rules in `xss.yaml` carry it; the
other spellings of the path (`REQUEST_URI`, `REQUEST_BASENAME`) stay `path`, as
upstream does not remove them.

- Benign: `/get/javascript-manual/document.cookie`, `/docs/window.location`,
  `/a/.innerHTML`.
- Attack: `/x/document.cookie;` (any byte outside the range keeps the target)
  and `?q=document.cookie` (parameters are never exempt), both CRS-941180.

### 3. `REQUEST_URI_RAW` includes the query

**Tests:** 921240-1/2 (both modes), 930100-3 (log mode).

`path_raw` (`REQUEST_URI_RAW`, and `REQUEST_LINE` as approximated) read the raw
path only, so CVE-2021-40438's `/?unix:AAAA…|http://…`, whose payload lives in
the query, never reached CRS-921240. The surface is now the raw path, then `?`
and the raw query when there is one (up to a `#`: the gateway's HTTP parser
drops the fragment before the engine sees the request, so CRS-920610 reads
what it read before). CRS-930100's encoded-traversal catalogue,
CRS-930110, CRS-944150..944152, CRS-920610 and CRS-932170 read it too; the
whole-corpus replay showed no new hit on a benign test.

- Benign: `?os=unix&pipe=a|b`, `?q=unix+socket`.
- Attack: `?unix:AAAAAAAAA|http://example.com/` and its `%3A` spelling
  (CRS-921240); `?foo=0x2e.%000x2f0x2e.%00/WINDOWS/win.ini` (CRS-930100).

### Regression tests

- `crates/waf-engine/src/checks/owasp.rs`:
  `xml_names_are_not_values_but_xml_values_still_are`,
  `a_plain_path_is_no_target_of_the_xss_keyword_rules`,
  `request_uri_raw_includes_the_raw_query`.
- `crates/waf-engine/src/checks/body_processors.rs`:
  `xml_parsed_holds_only_for_a_clean_typed_xml_body`.
- `crates/waf-engine/tests/crs_fp_batch1.rs`: the same benign and attack
  samples through the whole engine as the gateway drives it (header phase,
  then the body window), benign ones also under the shipped Lane 1 defaults.

## Harness fix found on the way

The CRS rule pack is located next to the configuration file's directory
(`../rules/owasp-crs`) unless `PRXWAF_OWASP_RULES_DIR` says otherwise. The FTW,
Lane 2 corpus and performance harnesses generate their configuration in their
work directory, so they started the WAF with an empty CRS (FTW failed its own
sanity check). They now export `PRXWAF_OWASP_RULES_DIR=$SRC/rules/owasp-crs`
unless the caller set it.

## What remains

Remaining log-mode PL1 failures outside `not-implemented` and
`paranoia-scope`: 43 missed detections (24 the WAF answered with `200`, 18 it
answered with `400`, one log-pattern assertion) and one harness entry.

**Refused before the CRS phase (not a detection gap), 18 tests.** 942500-1/2,
941100-1, 941110-2, 941160-1, 941240-2, 943100-1, 934100-13/14/23, 934130-7,
934160-7/22, 930120-9, 932250-5, 932260-28 and 921120-1/2 put bytes in the
request target that the gateway does not accept (quotes, angle brackets,
braces, spaces, raw control bytes). The request is answered with `400` and never
forwarded (a run with `REPLAY=1` records the status); go-ftw sees no rule id in
log mode and no `403` in cloud mode. Replayed through the engine directly, each
of them fires its rule. Nothing to fix in the CRS translation.

**Harness assertion, 1 test.** 933120-2 asserts on a log line pattern
(`match_regex`); CRS-933120 fires on its payload.

**Policy differences kept on purpose.**

- 920420 (18 tests): the request content-type allowlist is off by default
  (`[owasp] allowed_request_content_types = ["*/*"]`, B59), so ordinary
  non-form traffic passes; a site that wants upstream's list sets it.
- 911100-6: the converted CRS-911100 allowlist includes `DELETE` (with `PUT`,
  `PATCH`, `CONNECT` and `TRACE`), where upstream's default
  `tx.allowed_methods` is `GET HEAD POST OPTIONS`; a REST API needs them.

**Next candidates.**

- 920260-1/3: `%uFF0F`-style full-width `%u` encodings in the query.
- 921250-1/2: a `$Version=1` cookie (RFC 2109 cookie format).
- 933160-16: a PHP call split by a C comment that contains CR LF.
- The cloud-mode over-blocks (68 at PL1, 210 at PL2) are mostly rules that
  upstream logs but does not block on their own (the score of one rule at
  that level stays under the threshold, or the test asserts on a different
  rule); they need their own per-test attribution in cloud mode, which
  `tests/ftw/run.sh` provides with `REPLAY=1`.
- PL4 figures in `tests/ftw/baseline.json` were not re-recorded in this batch.
