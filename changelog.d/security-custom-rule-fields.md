- **Custom rules now compare decoded request fields, and an Allow rule no
  longer reaches past its scope.** Conditions read the raw request, so a rule
  written against the plain spelling of a value missed its percent-encoded or
  path-normalised forms, and an Allow rule, which skips CRS, could match a path
  the origin resolved outside the rule's prefix. Block, Challenge and Log rules
  now test `query`, `body` and `cookie` conditions on the raw and on the
  percent-decoded value, and `path` conditions on every form the URL deny list
  tests; negated operators (`ne`, `not_contains`, `not_in_list`) read the field
  as before, so they block no more ordinary traffic than they did. An Allow rule
  now matches only when every condition holds for every one of those readings,
  its `starts_with` and `starts_with_ci` path conditions end at a path-segment
  boundary unless the value ends in `/`, and it never matches a path the URL
  allow list treats as ambiguous, whatever its conditions or script say; a
  request it no longer matches is inspected as usual. The new operators
  `contains_ci`, `not_contains_ci`, `starts_with_ci`, `ends_with_ci`,
  `in_list_ci` and `not_in_list_ci` ignore ASCII letter case; the existing
  operators are unchanged (`eq` and `ne` already ignored it).
