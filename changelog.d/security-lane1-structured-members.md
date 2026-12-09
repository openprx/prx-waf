- **The SQL injection, XSS, command injection and path traversal pattern rules
  now read the members of a JSON or XML body the way an application receives
  them.** They read an urlencoded form value by value, but read a JSON or XML
  body only as text, in which a decoded value still ends at a quote or a tag,
  so an escape or a character reference could carry a value past rules that
  match it in a form. Each JSON or XML body of up to 64 KiB is now also read
  as its decoded members, one delimited value each, reported as
  `body(json-members)` or `body(xml-members)`. There is no new setting and no
  new refusal. Hosts without the OWASP CRS also get this reading, but it covers
  less there than on hosts with the CRS.
