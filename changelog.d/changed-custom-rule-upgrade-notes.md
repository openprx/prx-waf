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
  Log rule whose script returns something other than a boolean or `()`, such
  as a string, used to never match and now matches every request of its host:
  look for the `Custom rule script failed` warning after upgrading.
