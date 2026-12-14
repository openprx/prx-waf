- **The CRS rule pack is found from the configuration file, not the working
  directory, and a missing pack is reported instead of being replaced.** The
  same binary and configuration compiled 294 CRS rules when started from the
  repository root and 3 (the embedded minimal set) from any other directory,
  because the pack was looked up at the relative path `rules/owasp-crs` and a
  missing directory silently fell back to the minimal set. New `[owasp]` keys:
  `rules_dir` (relative values are resolved against the directory holding the
  configuration file; unset means `../rules/owasp-crs` from there, the layout
  of the release tarball, both container images and every compose file),
  `rule_pack` (`"crs"`, the default, or `"minimal"`, now the only way to load
  the minimal set) and `ready_when_degraded` (default `false`); environment
  overrides `PRXWAF_OWASP_RULES_DIR` (absolute path) and
  `PRXWAF_OWASP_RULE_PACK`. A pack directory that is missing, unreadable or
  yields no rule leaves the CRS empty and is logged at ERROR with the path
  tried. The pack now carries a manifest (`rules/owasp-crs/pack.toml`) with the
  rule counts a complete copy has; a pack that falls short of it, has a source
  that fails to parse, or has a rule that fails for a defect of the pack is
  "degraded". The startup log, `GET /api/rules/registry` (new `data.pack`) and
  the new admin-only `GET /api/system/readiness` report the pack's path,
  `sha256` digest, compiled request/response and rejected counts, status and
  problems. New public `GET /ready` answers 200 `{"status":"ready"}` when the
  database answers and the pack is complete (or `"minimal"` was selected, or a
  degraded pack is accepted with `ready_when_degraded = true`) and 503
  `{"status":"not_ready"}` otherwise, with no further detail; `/health` is
  unchanged. `prx-waf rules stats` prints the pack line. **Upgrade note:** if
  you relied on the working directory to find the pack — a configuration file
  outside the install root with the process started in it, as the shipped
  systemd unit does (`/etc/prx-waf/config.toml`, working directory
  `/opt/prx-waf`) — set `[owasp] rules_dir` or `PRXWAF_OWASP_RULES_DIR`; the
  shipped unit now sets `PRXWAF_OWASP_RULES_DIR=/opt/prx-waf/rules/owasp-crs`.
  Without it the CRS runs empty and `GET /ready` answers 503. A process
  started without any configuration file has no pack location and is not
  ready. If you edit the shipped pack and remove rules, lower the counts in
  `pack.toml`.
