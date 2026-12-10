- **Upgrade notes for stored custom rules.** Allow rules stored with an empty
  script stay inactive; save them again to activate. Such a script never
  parsed, so the rule never matched, and taking effect now would exempt
  requests from inspection that were inspected until now; the load logs one
  warning naming each such rule. The admin API has no edit call for custom
  rules, so saving again means creating the rule anew and deleting the old one;
  the API now stores an empty script as no script. Block, Challenge and Log
  rules stored with an empty script now take effect through their conditions. A
  stored script longer than the 4 KiB allowed for new rules still loads, with a
  warning, up to 64 KiB; a longer one is skipped with a warning naming the rule.
  A stored script that names anything other than a request field, such as a
  misspelt `paht`, failed whenever its evaluation reached that name; it is now
  skipped at load with a warning naming the rule. A stored Block, Challenge or
  Log script that fails on every request never matched, and would now match
  every request of its host. The load therefore runs each script once on a
  plain `GET /` request and skips, with a warning that names the rule and its
  action, a script that there calls a function name that no function has,
  such as `path.startswith(..)` or `query.contain(..)`; calls a function with
  a number of arguments that no function of that name takes, a method's
  receiver counted, such as `path.contains()` or `type_of(path, 1)`; reads a
  property that no type has, such as `path.lenght`; or returns something
  other than a boolean or `()`, such as a bare `path`. Other failing scripts
  still load and fail closed on the requests they fail on: failures that
  depend on the request (a function called on a missing value, a property
  read from a missing value, an index past the end, a number that does not
  parse, a sandbox limit), a misspelling in a branch that the plain request
  does not reach, and a closure that captures the variable it iterates
  (`Data race detected`), which fails on every request. Before
  upgrading, search the logs for `Rhai script error`: each such line is a
  script that failed, so its rule did not match; a Block, Challenge or Log
  rule whose script still fails after the upgrade matches instead. After
  upgrading, look for the warnings `Custom rule skipped at load` and
  `Custom rule script failed` and for the `custom_rule/script_failure`
  counter, and fix or disable those rules.
