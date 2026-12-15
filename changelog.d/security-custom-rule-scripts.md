- **Custom-rule scripts are compiled once and run in a bounded sandbox, and a
  Block, Challenge or Log rule whose script fails now matches.** A script was
  parsed again on every request, could allocate memory without a limit, could
  hold a worker thread with `sleep`, and logged a warning for every request on
  which it failed. Scripts are now compiled when the rule is loaded and run
  under a limit of 10,000 interpreter operations per evaluation (was 100,000),
  not counting the calls a closure makes for each element of an array (`filter`,
  `some`, `map` and similar), so such a script's time grows with the arrays it
  builds. Scripts cannot build a string over 1 MiB or an array or map over
  65,536 entries, `eval` and `try`/`catch` are unavailable, `sleep` does
  nothing, `pad` with an empty padding string leaves the string unchanged (it
  never returned before), and `print` and `debug` output is discarded. When a
  script fails on a request, a Block, Challenge or Log rule now matches instead
  of letting the request
  through. The causes include a sandbox limit, a number that does not parse, an
  index past the end, a method or property of a missing value, a function given
  arguments of the wrong type, and `parse_json` on text that is not standard
  JSON. As before, a script that calls a function or reads a variable that does
  not exist, or reads a property that no type has, and a script whose result is
  not a boolean, do not match on the requests that reach them; a misspelt
  property still fails closed when the script can build a map (`#{`,
  `parse_json`, `Fn`) or reads it from a missing value, because there the
  request may decide whether it exists; a `()` result (an `if` without `else`)
  counts as no match. An Allow rule never matches when its script fails. A
  script on which the scripting library stops with an internal error is now a
  failing script like any other: it is counted and logged, a Block, Challenge or
  Log rule matches, and an Allow rule does not. `parse_json` in scripts now
  reads only standard JSON and never evaluates its input: Rhai-only forms now
  fail to parse (single-quoted characters, `1_000`, hexadecimal numbers,
  expressions, comments, trailing commas, numbers beyond `f64`), and a detecting
  rule fails closed on them; top-level arrays, scalars and `null`, `\/`, and
  duplicate keys (the last one wins) now parse; and `to_json` output uses
  standard JSON formatting. A new rule's script may be at most 4 KiB and read
  only the request fields (`ip`, `path`, `method`, `query`, `host`,
  `user_agent`, `referer`, `content_type`, `content_length`); it is also run
  once on a plain `GET /` request and refused if there it misspells a function,
  variable or property, returns something other than a boolean or `()`, fails as
  a Block, Challenge or Log rule, exceeds the validation budget of 100,000 steps
  or 50 ms, or stops the scripting library with an internal error. Stored rules
  load unless they are malformed, over 64 KiB, use `eval` or `try`, or do not
  compile; a stored script that reads a misspelt variable still loads. Every
  failing evaluation is counted in
  `prxwaf_budget_events_total{subsystem="custom_rule",limit="script_failure"}`
  and logged at most once a minute per rule, with its class, the number of
  failures since the last warning and an escaped excerpt of the error. An empty
  script field now means that the rule has no script (Allow rules excepted; see
  the upgrade notes), and a stored `action_status` outside 100-599 now blocks
  with 403.
