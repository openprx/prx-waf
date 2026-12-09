- **Crafted markup can no longer slow the HTML analyser when many requests
  are inspected at the same time.** The content-security lane's HTML parser
  keeps the uncommon element and attribute names it reads in one table that
  every parse in the process shares, and markup could make concurrent
  inspections wait on that table far longer than the per-field parse budget
  allows for. The table is now hardened, and one inspected field may cause at
  most 2 560 updates to it, at most 1 024 on any one name, counted as they
  happen over the first parse and the document reparse together. A field past
  either limit is no longer parsed, is counted as
  `prxwaf_budget_events_total{subsystem="lane2_detector",limit="input_cap"}`,
  and marks the request degraded, as for the other parse limits; if only the
  document reparse passes it, what the first parse found still counts, and
  the pattern rules and the OWASP CRS still inspect and decide the request.
  Ordinary pages stay well inside the limits; the busiest benign page
  measured, a large product grid of uncommon attribute names sent as a whole
  document, uses a little over half of them. With many fields inspected at
  once, each may take slightly longer, about 0.17 ms per concurrent
  inspection. Attributes on tags the parser ignores are now charged to the
  per-field parse budget as well, which brings the costliest field found to
  about 3.3 ms, stated as about 4 ms. The engine now builds a patched copy of
  `string_cache` 0.9.0, kept in `vendor/string_cache`.
