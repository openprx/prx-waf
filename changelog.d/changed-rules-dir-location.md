- **`[rules] dir` is found from the configuration file, not the working
  directory.** The directory of the rule files outside the CRS pack (read by
  `rules validate` and the rule manager) was the relative path `rules/` taken
  from wherever the process was started, while `[owasp] rules_dir` had already
  moved to the configuration file's directory. `dir`, and every relative
  `[[rules.sources]]` `path`, are now resolved against the directory holding
  the configuration file; unset, `dir` is `../rules` from there, which is the
  layout of the release tarball, both container images and every compose file.
  New environment override `PRXWAF_RULES_DIR` (absolute path). A rule
  directory that does not exist is logged at ERROR with the resolved path when
  `run` starts and shown on the `Rules dir:` line of `rules stats`, and the
  rule manager reports it as a load error instead of skipping it in silence. **Upgrade note:** a
  configuration that set `dir = "rules/"` with the configuration file outside
  the install root must set an absolute `dir` or `PRXWAF_RULES_DIR`; the
  shipped systemd unit now sets `PRXWAF_RULES_DIR=/opt/prx-waf/rules`.
