- **The CPU time the OWASP CRS rules spend on one request body is now bounded,
  and a request over the bound is refused with 403.** The CRS read every window
  of a request body with no time limit, so a large body cost CPU in proportion
  to its size with nothing to stop it. The new `[owasp]` keys
  `body_deadline_ms` (default 100) and `body_deadline_ms_per_mib` (default
  4700) give each request a CRS budget of the base plus the rate for every MiB
  of body the CRS inspects, measured as the CPU time of the thread doing the
  work. **Behaviour change:** a request whose CRS body work passes its budget
  is refused with 403 (rule `CRS-LIMIT-001`) and counted under
  `prxwaf_budget_events_total{subsystem="crs",limit="body_deadline_ms"}`; in a
  `log_only` host it is logged and the CRS stops reading that request. A
  request whose CRS has read less than 64 KiB of body is never refused for
  time. The default rate is three times the costliest benign body measured, so
  ordinary traffic stays well inside it. If legitimate requests are refused,
  raise `body_deadline_ms_per_mib`, or set either key to `0` to switch the
  budget off; startup warns while it is off.
