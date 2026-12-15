- **Signed CRS rule packs, installed while the proxy runs.** With
  `[rule_packs] store_dir` and `trusted_keys` set, a pack (a directory or a
  `.tar` / `.tar.zst` archive: `pack.toml` listing every file with its
  SHA-256, an Ed25519 signature over it in `pack.toml.sig`, the rule files and
  wordlists) is verified, stored and compiled in a staging engine, and the
  answer shows the rules added, removed and changed and the compiled counts.
  Nothing changes on the request path until it is approved; approving swaps
  the CRS atomically with no restart, keeping the operator overrides. A
  canary runs an installed pack on a share of requests (by request id) or on
  listed sites, with evaluation and detection counters per pack, and is
  promoted or aborted. One rollback puts back the previous pack; the last
  `keep` packs stay on disk and the pinned pack is restored at start. Unsigned
  or untrusted packs are refused unless the development switch
  `allow_unsigned` is on. Install, approve, canary, promote, rollback and
  source changes are audit-logged with the administrator and the digest.
  New routes under `/api/rule-packs`; the CLI's `rules import`, `rules
  update`, `rules reload` and `sources add/remove/update/sync` now work
  (through the admin API, with the admin JWT in `PRX_WAF_ADMIN_TOKEN`), plus
  `rules packs/approve/canary/promote/abort/rollback`. Packs are fetched only
  from approved sources (`[[rule_packs.sources]]` or added through the API;
  `https`, or `http` to loopback). External rule sources leave the feature
  status list; `[[rules.sources]]` is not read by the proxy and logs a
  warning when set. In a cluster the Main publishes the pack in force and the
  canary as the policy kind `rule_pack`, and every worker verifies the
  signature with its own trusted keys before running it. The rollback history
  of `custom_rules` and `rule_overrides` is now kept in the database
  (migration `0021`, table `policy_history`), so a cluster rollback survives a
  restart of the Main and a failover. See `docs/rule-packs.md`.
