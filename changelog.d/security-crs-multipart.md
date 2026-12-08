- **CRS multipart and upload inspection hardening.** CRS reads the multipart
  boundary as the `Content-Type` parameter named `boundary`, with the RFC 9110
  parameter grammar, and inspects upload names more robustly. **Behaviour
  change:** a multipart request body that fails strict validation is now
  answered with `403`, rule `BODY-200003`, as ModSecurity's rule 200003
  (`MULTIPART_STRICT_ERROR`) does: no `boundary` parameter, more than one, a
  boundary that is empty, longer than the 70 characters RFC 2046 allows,
  unterminated or ambiguous, or a complete body that holds no part. A host in
  `log_only_mode` logs it instead; a host with CRS off is not affected.
