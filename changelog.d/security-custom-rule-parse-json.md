- **Custom-rule scripts no longer evaluate request data passed to
  `parse_json`.** Custom-rule scripts that passed a request field to
  `parse_json` evaluated script expressions contained in that field, a
  behaviour of the scripting library's JSON reader that has since been fixed
  upstream, so a client could make such a rule hold a worker thread.
  `parse_json` in scripts now reads only standard JSON and never evaluates its
  input. Only rules whose script calls `parse_json` on request data were
  affected.
