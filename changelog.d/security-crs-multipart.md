- **CRS multipart and upload inspection hardening.** CRS reads the multipart
  boundary as the `Content-Type` parameter named `boundary`, with the RFC 9110
  parameter grammar, and inspects upload names more robustly. **Behaviour
  change:** a multipart request body that fails strict validation is now
  answered with `403`, rule `BODY-200003`, as ModSecurity's rule 200003
  (`MULTIPART_STRICT_ERROR`) does: no `boundary` parameter, more than one, a
  boundary that is empty, longer than the 70 characters RFC 2046 allows,
  unterminated, ambiguous, or holding a `;` or `,` even when quoted, a body
  whose first inspection window holds no part (whatever length the request
  declares, chunked included), a delimiter line after the closing
  delimiter, a line that starts with the delimiter but is neither a delimiter
  nor the close, a part header continued on the next line or holding a NUL,
  more than one `Content-Disposition` in a part, or a `Content-Disposition`
  that common origin parsers would read differently (a repeated `name` or
  `filename`, `name*`/`filename*`, single quotes, backslash escapes, or
  anything outside the token and quoted-string grammar). The boundary
  parameter must follow `boundary=` directly, and an unquoted boundary must be
  a token. An unquoted `name` or `filename` token is now read as an upload
  name. A host in `log_only_mode` logs it instead; a host with CRS off is not
  affected. `BODY-200003` is not reported to the community feed.
