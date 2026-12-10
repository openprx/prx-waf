- **Request bodies of non-ASCII text no longer cost the OWASP CRS rules
  several times what ASCII text does, because the CRS regexes now read `\b`,
  `\w`, `\d` and `\s` as ASCII, as upstream's PCRE does.** The converted
  patterns gave those escapes Unicode meaning, which upstream never does, and
  a Unicode word boundary keeps the regex engine off its fast path for any
  value with a non-ASCII byte, so JSON, form, multipart or XML bodies of
  Unicode prose cost the CRS up to about eight times the same bodies in ASCII.
  The escapes and their negations are now given their ASCII meaning when the
  rules load; explicit Unicode classes and literal non-ASCII text are
  unchanged, the rule files are unchanged, and a pattern that cannot be read
  that way exactly is refused at startup with a WARN rather than compiled
  with Unicode classes. ASCII text matches exactly as before. **Behaviour
  change:** on non-ASCII text the CRS now matches as upstream does, a little
  more in some SQL injection rules and a little less in others. A letter
  outside ASCII counts as a non-word character, so at paranoia level 2 and
  above a SQL function name that follows one and precedes a parenthesis can
  match (`Köln (` reads as `ln(`); a host that sees such matches treats them
  as any other CRS false positive at that level. Measurements and the rules
  that change: `docs/dos-budget.md` §2.3.
