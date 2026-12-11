- **On a host in `log_only_mode`, the CRS now also reads the body window that
  holds a strict multipart error, and the rule-hit audit log records the
  refusal as rule 200003.** The window that found the error was not given to
  the rules, so an attack in the same window, and rules such as 922120 that
  read the refused part's headers, left no line in the audit log that
  `DetectionOnly` tooling reads. The engine now does what ModSecurity does in
  `DetectionOnly` after 200003: it writes a 200003 line, then lets the rules
  read the same view (the parts up to the error, the raw bytes after it) and
  write theirs. The window's result is still the strict refusal, so security
  events and metrics are unchanged. Blocking hosts are unchanged: they refuse
  before the rules read the window.
