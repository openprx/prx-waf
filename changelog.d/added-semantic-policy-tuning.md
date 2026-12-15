- **Lane 2 semantic detection can be tuned per site from the admin UI and
  API.** A new Semantic Tuning page (and `/api/semantic-policy`) lists each
  site's hits per attack family over a window: shadow hits (the request went
  through) and enforced blocks, with the rule keys, score and recommendation.
  An administrator labels a hit true or false positive with a note, and the
  summary shows label counts and precision per site and family. A change (one
  family set to `log_only`, `enforce` with a share of clients, `off`, or
  `inherit` to remove the entries, on listed sites or on every site) can be
  previewed first: recent hits are replayed with the request path's own
  decision function under the policy in force and the candidate, and the
  answer counts what moves from log to block and back, per site and family,
  including hits labelled false positive that would be blocked. Applying a
  change stores a new version of the staged policy with the administrator and
  the reason and takes effect on the request path at once; a rollback restores
  the previous or a named version and requires a reason. Two changes made from
  the same version conflict (`409`) instead of one silently overwriting the
  other. A staged entry for a site wins over one for every site, which wins
  over `[content_security]` in the config file; warmup, the circuit breaker,
  the site's `log_only_mode` and the blind-view guard still apply, and
  `enforce` blocks only the hits the lane recommends blocking (score at the
  family's `block_threshold`); a hit recommended for logging stays a log.
  Startup warns when the lane is enabled but no attack family is configured,
  which scores nothing. Every
  semantic observation now also records its primary family, whether a block
  could enforce, and what the request path did (migration `0022`, which also
  adds `semantic_observation_labels` and `semantic_policy_versions`). Labels,
  stages and rollbacks are audit-logged. In a cluster the Main publishes the
  version in force as the policy kind `semantic_policy`. See
  `docs/semantic-tuning.md`.
