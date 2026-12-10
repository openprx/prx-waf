- **Custom-rule scripts are compiled once and run in a bounded sandbox, and a
  Block, Challenge or Log rule whose script fails now matches.** A script was
  parsed again on every request, could allocate memory without a limit, could
  hold a worker thread with `sleep`, and logged a warning for every request on
  which it failed. Scripts are now compiled when the rule is loaded and run
  under a limit of 10,000 interpreter operations per evaluation (was 100,000);
  the calls a closure makes for each element of an array (`filter`, `some`,
  `map` and similar) are not counted, so such a script's time grows with the
  arrays it builds. Scripts cannot build a string over 1 MiB, an array over
  65,536 elements or a map over 1,024 entries, `eval` is unavailable, `sleep`
  fails at once, and `print` and `debug` output is discarded. A new rule's
  script may be at most 4 KiB. A script may read only the request fields
  (`ip`, `path`, `method`, `query`, `host`, `user_agent`, `referer`,
  `content_type`, `content_length`); any other name is refused when the rule
  is checked or loaded, and a `()` result (an `if` without `else`) counts as
  no match. When the rule is checked or loaded, its script also runs once on
  a plain `GET /` request and is refused if it calls a function name that no
  function has (`path.startswith`), calls a function with a number of
  arguments no function of that name takes (`path.contains()`), reads a
  property no type has (`path.lenght`), or returns something other than a
  boolean or `()` there, since such a script fails on every request. When a
  script fails at run time, for example because a large request pushed it past
  one of these limits or its data made an index miss, or when it returns
  something other than a boolean, a Block, Challenge or Log rule now matches
  instead of letting the request through, and an Allow rule still does not
  match. Each failure is counted in
  `prxwaf_budget_events_total{subsystem="custom_rule",limit="script_failure"}`
  and logged at most once a minute per rule, with the number of failures since
  the last warning and an escaped excerpt of the error. A stored rule whose
  script does not compile is skipped with one warning at load instead of
  failing on every request, an empty script field now means that the rule has
  no script (Allow rules excepted; see the upgrade notes), and a stored
  `action_status` outside 100-599 now blocks with 403.
