- **A version and capability manifest generated from the build.** One
  document says what a build is and enforces: version, commit, the CRS
  pack's upstream release with its declared, compiled, request, response and
  not-enforced rule counts (against the lower bounds in `pack.toml`), the
  Lane 2 semantic rule keys (total, families, shipped on/off) with the lane's
  mode both as compiled and as configured, and the status of the unfinished
  features. It is served by `GET /api/system/manifest` (admin, live
  posture), printed by `prx-waf info [--format json]` for any
  configuration, and committed as `docs/capabilities.json` for the shipped
  configuration; a test fails when the committed file no longer matches the
  build. `prx-waf --version` now names the commit. The README's numbers, its
  pinned-version examples (they still said `v0.2.60`) and the CRS regression
  tables in `tests/ftw/README.md` (cloud PL2 said 80.36%; the baseline is
  80.96%, and seven other cells had drifted) are generated from those files
  by `scripts/capabilities.py render`, and CI's preflight runs
  `scripts/capabilities.py check`, which fails when they drift.
