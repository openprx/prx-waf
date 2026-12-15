- **Unfinished features say what they really do.** Four features exist in the
  code but do not act on traffic as their names suggest; the new
  `GET /api/system/features` (and a Feature status card under Settings, in
  every shipped locale) lists them with their real status:
  - custom rule action `challenge`: there is no challenge page, a matching
    request is blocked exactly as `block`. Such rules are still accepted and
    keep blocking; create, update, list and dry-run answers carry a
    `warnings` entry saying so.
  - WASM plugins: compiled at startup, never called on the request path.
    `POST /api/plugins` and `POST /api/plugins/:id/enable` now answer `422`
    before anything is stored. Stored plugins stay listed (with
    `"applied_to_traffic": false`) and can be disabled and deleted.
  - reverse tunnels: a client can register, no request is forwarded.
    `POST /api/tunnels` now answers `422`; stored tunnels stay listed (with
    `"forwards_traffic": false`), their clients can still connect, and they
    can be deleted.
  - external rule sources: nothing loads or fetches `[[rules.sources]]`. The
    `sources add` / `sources remove` refusals no longer tell the operator to
    edit the configuration and restart, which changed nothing either.

  The README no longer advertises remote rule source loading, a WASM plugin
  system or tunnel access as features, its `[[rules.sources]]` example is
  gone, `bot add` lists the actions that exist (`block`, `allow`), and the
  stale "hardcoded path" notes for the CRS pack (CLI messages,
  `configs/default.toml`, `rules/*/README.md`) name `[owasp] rules_dir`.
  **Upgrade note:** a script that uploads or enables a plugin or creates a
  tunnel now gets `422`.
