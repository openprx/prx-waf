- **Upgrade notes for stored custom rules.** Allow rules stored with an empty
  script stay inactive; save them again to activate. Such a script never parsed,
  so the rule never matched, and taking effect now would exempt requests from
  inspection that were inspected until now; the load logs one warning naming
  each such rule. The admin API has no edit call for custom rules, so saving
  again means creating the rule anew and deleting the old one; the API now
  stores an empty script as no script. Block, Challenge and Log rules stored
  with an empty script now take effect through their conditions. A stored script
  longer than the 4 KiB allowed for new rules still loads, with a warning, up to
  64 KiB; a longer one is skipped with a warning naming the rule. A stored
  script that names `eval` is skipped the same way. Stored scripts are compiled
  at load but not run. A script with a misspelt variable such as `paht` still
  loads and, like a misspelt function, does not match on the requests that reach
  it, as before. A `///` or `/**` comment still reads as a comment, except where
  Rhai miscounts its position: after a `\${` earlier on its line, or anywhere
  after a lone carriage return (one without a line feed) that ends a `//`
  comment or follows a back-tick, or after a raw string with a quote at a line
  end. Such a script is skipped with a warning naming the rule, as is one with
  more than 256 of these comments. **Behaviour change:** on every request where
  a Block, Challenge or Log script fails for a reason other than a misspelt
  function or variable, the rule now matches. If that failure happens on
  ordinary requests, those requests are blocked after the upgrade. Examples are
  `query.parse_int() > 5` on an empty query, `content_length.len`,
  `path.chars().filter(..)`, and `parse_json(query)` on a query that is not
  JSON. A misspelt property counts as such a failure when the script builds a
  map (`#{`, `parse_json`, `Fn`) or reads the property from a missing value, as
  in `path.split("/").get(2).lenght`. A map built through a function whose name
  the script puts together at run time, such as `map("parse_" + "json")`, is not
  recognised as one, so a misspelt property read from it does not match; only an
  operator can write such a script, but the request then decides whether that
  read fails, and a read that fails does not match instead of failing closed.
  Before upgrading, search the logs of the running version for `Rhai script
  error`: it logs every failing evaluation, so each such line marks a script
  that failed; fix or disable those rules. After upgrading, watch for the
  warnings `Custom rule script failed` with `class=failure` and `Custom rule
  skipped at load`, and for the `custom_rule/script_failure` counter.
