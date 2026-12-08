- **Multipart bodies larger than one inspection window.** CRS now reads a
  `multipart/form-data` body in one pass across all of its inspection windows,
  so every field, file name and part header is inspected wherever a window
  edge falls, and the text before the first and after the last delimiter is
  inspected as request-body text. **Behaviour change:** `BODY-200003` also
  refuses a multipart body with more than 1000 parts, a part header block over
  8 KiB or 32 lines, more than 64 bytes of padding after a boundary, a line
  that starts with the boundary but is not a delimiter line, or a body whose
  windows arrive with a gap between them. A host in `log_only_mode` logs a
  strict refusal once per request and goes on inspecting the rest of the body.
