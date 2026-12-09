- **The OWASP CRS rules that upstream marks `multiMatch` now test every form
  their transformation chain produces, as upstream does.** These rules ran
  their pattern only against the fully transformed value. Where a decoding or
  normalising step sits in the middle or at the end of a rule's chain, that
  final form can differ from every form the pattern was written for, so the
  rule could miss what it exists to catch: plaintext Node.js injection and
  denial-of-service payloads passed the default configuration at paranoia
  level 1, and a path traversal spelling that the chain's last step rewrites
  passed the traversal rule. The eight converted rules concerned (930110,
  934100, 934101, 934130, 934160, 942100, 942131 and 942500) now test the
  untransformed value and its form after every transformation step that
  changed it; a step that changes nothing adds no test. Among other things,
  930110 now detects path traversal written with Windows-style backslash
  separators. The converter carries the property as `multi_match`, and a test
  checks it against the upstream record. As in upstream CRS, the flagged
  rules now also match intermediate forms, so some benign text can match at
  the default settings: 934100 matches Node.js stack traces
  (`process.processTicksAndRejections`) and JavaScript-like text such as
  `require.main` or `console.log(`. Endpoints that receive such text, error
  reporting and logging for example, may need a per-endpoint or path-scoped
  rule exclusion. The paranoia level 2 rule 942131 drives its chain with
  every matching form, where upstream checks only the last match, so it can
  detect a few requests that upstream does not. A value is tested at most
  once more per transformation step; on benign JSON and form bodies and on
  large header sets this adds about 1-15% to the CRS evaluation time at
  paranoia level 1, and up to about 20% at level 2. A crafted, heavily
  encoded value can raise the CRS time of its request to about 1.5-2.3x,
  about 10-20 ms per 60 KiB body window, within the existing worst cases.
