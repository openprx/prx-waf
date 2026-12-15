- **Three CRS translation differences that blocked benign requests or missed
  attacks are fixed, each with benign and attack regression samples.** An XML
  element or attribute *name* is no longer read as a value: for a body the XML
  processor parsed cleanly, the rules that read `REQUEST_BODY` together with
  `XML:/*` read the XML surfaces only, as upstream does, so
  `<java.lang.Runtime>…</java.lang.Runtime>` as `application/xml` no longer
  trips CRS-944100/944110/944120/944210, while the same class name as element
  text or attribute value still does; a sniffed or not cleanly parsed body
  keeps the whole-body read. A path made only of letters, digits and `-./_` is
  no longer a target of the 32 XSS keyword rules upstream rule 941010 exempts
  (`xss-perf-disable`), so `/manual/document.cookie` passes CRS-941180; the
  converter spells that conditional target `path_xss`. `REQUEST_URI_RAW` now
  includes the raw query, so CVE-2021-40438's `/?unix:…|http://…` is refused by
  CRS-921240. The CRS regression baseline moves by these tests only: log mode
  over-blocks 25 → 0 at PL1 and 31 → 0 at PL2, cloud mode 1414 → 1387 failed
  at PL1 and 890 → 857 at PL2, no test from pass to fail
  (`docs/crs-fp-batch-1.md`). The FTW, Lane 2 corpus and performance
  harnesses now point the WAF at the tree's CRS pack
  (`PRXWAF_OWASP_RULES_DIR`); with their generated configuration in the work
  directory they had started it with an empty CRS.
