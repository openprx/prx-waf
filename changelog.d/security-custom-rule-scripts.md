- **Custom-rule scripts are compiled once and run in a size-limited sandbox.**
  A script was parsed again on every request, could allocate memory without a
  limit, and logged a warning for every request on which it failed. Scripts are
  now compiled when the rule is loaded and are limited to 4 KiB of source and
  10,000 operations per evaluation (was 100,000); they cannot build a string
  over 1 MiB, an array over 65,536 elements or a map over 1,024 entries, `eval`
  is unavailable, and `print` and `debug` output is discarded. A script that
  fails still does not match, and its warning is logged at most once a minute
  per rule with the number of failures since the last one. A stored rule whose
  script does not compile is skipped with one warning at load instead of failing
  on every request, an empty script field now means that the rule has no
  script, and a stored `action_status` outside 100-599 now blocks with 403.
