- **Multipart form fields in UTF-16 or UTF-32 are now inspected as the text
  they carry, and fields in other charsets that are not ASCII-compatible are
  refused.** A field part's `charset`, and a byte-order mark at the start of
  its value, were ignored, so the rules read such a field as its raw bytes
  while an origin that decodes a part by its charset reads the text. A field
  that declares UTF-16 or UTF-32, or opens with their byte-order mark, is now
  also read transcoded, beside its bytes. A field part whose `charset` is
  neither ASCII-compatible nor UTF-16 or UTF-32 (UTF-7, EBCDIC code pages,
  ISO-2022, unknown names) or is given twice, whose UTF-16 or UTF-32 text is
  not well-formed, or a `_charset_` field naming any charset that is not
  ASCII-compatible (UTF-16 and UTF-32 included), is refused
  with `403` (`BODY-200003`, reason `part_charset`) on hosts with the CRS, and
  counted as `prxwaf_budget_events_total{subsystem="multipart",
  limit="part_charset"}`. File parts are unaffected. The CRS part-charset
  rules 922100 and 922110 were never converted; the multipart scanner now
  covers what they check. No configuration change.
