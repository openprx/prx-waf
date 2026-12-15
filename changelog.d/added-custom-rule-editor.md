- **The Custom Rules page edits conditions and scripts, saves in place and can
  test a rule before saving it.** The page used to submit a fixed empty
  condition list and offered only create and delete. It now has a condition
  editor (field, header name, operator and value rows for every field and
  operator the engine's validator accepts, match all or any), a script mode,
  editing of existing rules through `PUT /api/custom-rules/{id}` with
  `expected_version`, the validator's message shown with the condition it
  names, a reload prompt when another change got there first (`409`), and the
  stored version and runtime status (`applied`, or the reason it is not) of
  every rule. Conditions the rows cannot show without loss are edited as JSON
  and saved as written; a field left untouched is sent back exactly as it was
  loaded. New `POST /api/custom-rules/dry-run` (admin) takes a rule definition
  and a sample request (method, path, query, headers, body, client address),
  runs the same validator as create (`400`) and evaluates the rule alone, as
  the request path does, without storing, loading or broadcasting anything,
  and answers `matched`, the outcome (match, no match, an Allow rule on an
  ambiguous path, or the script's failure) and the action. `PUT` with the
  definition exactly as stored is now a no-op: nothing is written, the version
  stays, and the answer carries `"changed": false` (`"changed": true` after a
  write). Strings are in all ten shipped languages.
