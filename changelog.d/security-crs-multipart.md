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
  nor the close (spaces or tabs after the boundary included, as ModSecurity
  refuses them), a part header block cut short by a delimiter line, a part
  header continued on the next line or holding a NUL, more than one
  `Content-Disposition` in a part, or a `Content-Disposition` that common
  origin parsers would read differently (a repeated `name` or `filename`,
  `name*`, a `filename*` other than one `filename*=UTF-8''<percent-encoded>`
  beside a `filename`, single quotes, backslash escapes, or anything outside
  the token and quoted-string grammar). The boundary parameter must follow
  `boundary=` directly, and an unquoted boundary must be a token. An unquoted
  `name` or `filename` token is now read as an upload name, and the
  `filename*` that .NET's `HttpClient` sends beside every `filename` is read
  too: CRS inspects both names. File names holding an escaped quote or
  backslash (`\"`, `\\`), as Go and some older curl and urllib3 versions
  write them, are now refused as `BODY-200003`; the shipped CRS-920120
  already blocked them, so only a host that excludes that rule sees the
  change. A host in `log_only_mode` logs it instead; a host with CRS off is not
  affected. `BODY-200003` is not reported to the community feed.
