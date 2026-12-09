- **The OWASP CRS now evaluates header and request-line variables once per
  request instead of once per body window.** The CRS runs in the header phase
  and again for every 64 KiB window of the request body, and every run
  re-tested the whole request head. A request with a large head and a long
  body therefore cost the head's CRS time once per window, so a single client
  could tie up a CPU core for seconds per request at a low request rate. Each
  rule's result over the head is now computed once per request and reused by
  every later window, which evaluates only the body. Verdicts, anomaly scores
  and audit records are unchanged: every window still scores the whole
  request. Measured with a head of about 300 KiB, a later `text/plain` window
  drops from about 100 ms of CRS time to under 1 ms, and a 10 MiB body from
  about 16 s to about 0.1 s; JSON windows now cost the same as with an
  ordinary head. No configuration change is needed.
