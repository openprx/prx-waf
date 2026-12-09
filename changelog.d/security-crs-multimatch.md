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
  changed it; a step that changes nothing adds no test. The converter carries
  the property as `multi_match`, and a test checks it against the upstream
  record. A value is tested at most once more per transformation step; on
  benign JSON and form bodies and on large header sets this adds about 1-15%
  to the CRS evaluation time at paranoia level 1, and up to about 20% at
  level 2. No configuration change is needed.
