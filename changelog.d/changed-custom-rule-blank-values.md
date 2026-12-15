- **The admin API refuses a custom rule without a name, or with a condition
  that has no value.** A rule whose name was empty or whitespace was stored,
  and so was a condition such as `path starts_with ""`, which matches every
  request on every site the rule covers (the same for `contains`,
  `ends_with`, `regex`, their `_ci` variants and an empty `in_list` /
  `not_in_list`). `POST` and `PUT /api/custom-rules` now answer `400` with
  `the rule needs a name` or `condition N: the value is empty ...`, and store
  nothing; `eq` and `ne` still take an empty value, as in the editor.
  `prx-waf apply` checks every custom rule of the document with the same
  validator and stops before its first write, naming each refused rule.
  **Upgrade note:** a rule stored before this change keeps loading and is
  enforced as stored; the log carries a WARN naming it, and the next save of
  that rule must give it a name and a value.
