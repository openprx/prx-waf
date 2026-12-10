- **Multipart form fields in UTF-16 or UTF-32, declared on the part or on the
  request, are now inspected as the text they carry, and charsets that are not
  ASCII-compatible are refused.** A field part's `charset`, the request's
  `charset`, and a byte-order mark at the start of a value were ignored, so the
  rules read such a field as its raw bytes while origins that decode a field
  by one of them (ASP.NET Core, busboy, Jetty, Tomcat, Django, Spring,
  commons-fileupload) read the text. A field that declares UTF-16 or UTF-32
  (under any name the JDK, Python, .NET, WHATWG or `iconv-lite` accept), has
  no `charset` of its own in a request that declares one, or opens with their
  byte-order mark, is now also read transcoded, beside its bytes, in both byte
  orders where its `charset` fixes none or a mark contradicts it.
  Charsets in which every byte below 0x80 standing alone is its ASCII
  character, with no escape or shift sequences (UTF-8, ISO-8859, windows-125x,
  Shift_JIS and code page 932, EUC-JP, EUC-KR and code page 949, GBK, GB18030,
  Big5, KOI8, TIS-620, IBM866, Mac Roman, Mac Cyrillic, under their WHATWG
  labels), are read as their bytes as before, and so is a field under an
  empty `charset`. Refused with `403` (`BODY-200003`, reason `part_charset`)
  on every host that reads bodies, Lane-1-only hosts included, and counted as
  `prxwaf_budget_events_total{subsystem="multipart",limit="part_charset"}`:
  a part or request `charset` that is none of these nor UTF-16 or UTF-32
  (UTF-7, EBCDIC code pages, ISO-2022, HZ, Python text transforms, unknown
  names) or is given twice; a `Content-Type` whose `charset` parameter readers
  could disagree on, that has none before a `charset`, or that holds a byte
  above 0x7F, which a reader folding case beyond ASCII can read as a
  `charset`; a part `charset` other than a UTF-16 or UTF-32 request
  `charset`; UTF-16 or UTF-32 text that is not well-formed; and a
  `_charset_` field naming any charset that is not ASCII-compatible (UTF-16
  and UTF-32 included). A refused request `charset`
  is refused before the body is sent, and in `log_only_mode` logged once, with
  the first body window. File parts are unaffected.
  The CRS part-charset rules 922100 and 922110 were never converted; the
  multipart scanner now covers what they check. Reading a declared field
  twice or three times costs CRS time in proportion; the CRS request-body time
  budget bounds it. No configuration change.
