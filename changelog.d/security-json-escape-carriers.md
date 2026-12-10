- **JSON escapes in query parameters, form fields, cookies and multipart parts
  are now decoded for inspection.** An origin that JSON-decodes such a value
  reads a backslash escape as the character it encodes, but escapes were only
  decoded for a JSON request body, so the CRS and the native detectors read
  these values in a form the application does not. Each value that holds an
  escape now also reaches the CRS (`ARGS`, `REQUEST_COOKIES`) and the native
  detectors (path, query, cookie and form body) unescaped once.
  Parameter names and headers are not unescaped. A value without a backslash
  costs one byte search; CRS argument work grows at most twofold, and only for
  values that hold one. No configuration change.
