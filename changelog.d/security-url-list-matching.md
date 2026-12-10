- **URL allow and deny rules now read the request path the way origins do.**
  A deny rule was tested only on the raw, the decoded and the dot-segment-free
  path, letter for letter, so origins that route case-insensitively, strip `;`
  path parameters or take `\` as a separator (IIS, Express, Tomcat, Spring)
  could be reached past it under another spelling. A deny rule now ignores ASCII
  letter case and is also tested on the path with `;` parameters removed, `\`
  read as `/`, IIS `%uXXXX` escapes decoded and a trailing `/` dropped. An allow
  rule no longer applies to a path that contains `;` (a `;jsessionid=` suffix
  included), `\`, a `%uXXXX` escape or percent-encoded bytes that are not UTF-8;
  such requests are inspected like any other. Allow rules stay case-sensitive.
  In both lists a `Prefix` pattern now ends at a path-segment boundary: `/admin`
  covers `/admin` and everything below `/admin/`, but no longer
  `/administrator` or `/admin.php`, and a pattern that ends in `/` is a plain
  prefix as before. A deny list that relied on the looser prefix needs an extra
  `Exact` or `Contains` rule for those names. No configuration change is needed.
