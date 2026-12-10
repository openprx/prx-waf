- **The CPU time the OWASP CRS rules spend on one request body is now bounded,
  and a request over the bound is refused with 403.** The CRS read every window
  of a request body with no time limit, so a large body cost CPU in proportion
  to its size with nothing to stop it. The new `[owasp]` keys
  `body_deadline_ms` (default 100) and `body_deadline_ms_per_mib` (default
  2900) give each request a CRS budget of the base plus the rate for every MiB
  of body text the CRS reads: the body's bytes, and the text of every further
  reading of them (a body or form field in a UTF-16 or UTF-32 charset, read
  once per form the WAF reads it in), measured as the CPU time of the thread
  doing the work and multiplied by a factor for the host's paranoia level,
  which runs more rules: 1.0, 2.0, 2.5 and 2.5 at levels 1 to 4. The budget grows with
  the text the CRS reads, which is at most a fixed small multiple of the body
  size, so the bound stays proportional to the body. **Behaviour change:** a
  request whose CRS body work passes its budget is refused with 403 (rule
  `CRS-LIMIT-001`) and counted under
  `prxwaf_budget_events_total{subsystem="crs",limit="body_deadline_ms"}`; in a
  `log_only` host it is logged and the CRS stops reading that request. A
  request whose CRS has read less than 64 KiB of body is never refused for
  time. The budget is a backstop, not a speed-up: the default rate is 1.5
  times the costliest ordinary body measured on the slower (efficiency) cores
  of the reference machine, measured once the CRS regexes read their class
  escapes as ASCII, and the factors keep at least that margin at every level.
  Some unusual bodies cost up to about four times as much per byte as the
  costliest ordinary one and can be refused on slow cores; on hardware slower
  than the reference machine the margin for ordinary traffic narrows too. If
  legitimate requests are refused, raise `body_deadline_ms_per_mib`, or set
  either key to `0` to switch the budget off; startup warns while it is off.
  Measurements and hardware: `docs/dos-budget.md` §2.3.
