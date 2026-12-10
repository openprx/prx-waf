- **Backslash escapes in cookie values are now decoded for inspection the
  ways Python frameworks decode them.** Django, Flask (Werkzeug), aiohttp,
  Bottle and CherryPy (`SimpleCookie`), Pyramid (WebOb) and other Python
  stacks decode octal and single-character backslash escapes in cookie
  values before the application reads them, each with its own grammar: a
  quoted value that holds `;` or ends at white space, an unquoted value, a
  chunk without a name, the escaped bytes read as UTF-8, or the result
  percent-decoded again. A value written that way reached the origin in a
  form neither detection lane inspected. When the `Cookie` header holds a
  backslash, the CRS (`REQUEST_COOKIES`) now also reads each value as those
  parsers read it, and that JSON-unescaped once, and the native detectors read
  the header with its quoted values unquoted and with every escape decoded.
  Headers without a backslash are unchanged. The native detectors' copies
  count against `content_security.lane1.max_header_scan_bytes`. No
  configuration change.
