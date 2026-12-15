- **A request body without a `Content-Type` is read by the CRS parameter
  rules.** No body processor claims such a body, so it reached only
  `REQUEST_BODY`, and the CRS rules that read parameters, headers and cookies
  never saw it: `${jndi:ldap://…}` in the body of a `GET` (or `POST`, `PUT`,
  `DELETE`) without a `Content-Type` was allowed under the full CRS, while the
  same bytes as a form field were refused by CRS-944150. Upstream CRS leaves
  this gap open unless `tx.enforce_bodyproc_urlencoded` is set. An untyped body
  that the request-body admission classes as text is now also one anonymous
  `ARGS_POST` member, decoded as `REQUEST_BODY` is; it has no name, so its line
  breaks never reach `ARGS_NAMES` (CRS-921150). A request without a body is
  unchanged; a sniffed JSON document keeps its own members; a declared type,
  `text/plain` included, keeps its own processor; an untyped body of a method
  other than `POST` with a NUL byte in its first window is opaque, as Lane 1
  classes it, and stays out. The member is evaluated under the same CRS body
  budget as every other window. **Upgrade note:** clients that send text bodies
  without a `Content-Type` now have those bodies scored by the parameter rules,
  as a form field would be.
