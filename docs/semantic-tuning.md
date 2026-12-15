# Semantic tuning: shadow hits, labels, preview, staged enablement, rollback

The Lane 2 semantic lane ships in shadow (`[content_security] enforcement_mode
= "log_only"`): it scores every request and records what it would have done,
and never blocks. The config file can switch a family to `enforce` with a
global rollout width (`rollout_bps`), but only for every site at once and only
with a restart. This page is the operational path between the two: watch the
hits of one site, label them, preview a change against them, enable it on a
few sites or a share of clients, and roll it back with a reason.

Admin UI: **Semantic Tuning**. API: `/api/semantic-policy`.

## The staged policy

A **staged entry** names a site (its host code, or `*` for every site), an
attack family (`sql_injection`, `rce`, `xss`, `traversal`, `xxe`,
`nosql_injection`, `ssti`, `ldap_injection`, `xpath_injection`,
`deserialization`), a mode and, for `enforce`, a rollout width in basis points
(0–10000; the UI takes a percentage).

| mode | effect for that site and family |
|---|---|
| `log_only` | shadow: a hit is logged, never blocked |
| `enforce` | a hit the lane recommends blocking is blocked for the share of clients inside the rollout |
| `off` | no action and no shadow security event (the observation row is still written) |

`enforce` changes what happens to a hit the lane **recommends blocking**,
nothing else. A hit is recommended for blocking when its score reaches the
family's `block_threshold` (80 in the shipped config, which for
`sql_injection` takes both the structural and the AST detector agreeing on
one field); between `log_threshold` and `block_threshold` it is recommended
for logging and stays a log under `enforce`. The hits list shows each hit's
`recommendation`, the summary counts them as `recommended_block`, and the
preview moves only those rows to `block`: a site whose hits are all `log`
recommendations previews `to_block: 0` and blocks nothing when staged.

For a request the engine takes the **primary family** of the semantic verdict
and looks up, in order: the entry for the request's site, the `*` entry, and
then the config file (`enforcement_overrides`, else `enforcement_mode`, with
the config file's `rollout_bps`). Every other guardrail still applies to a
staged `enforce` exactly as to a config-file one:

- the restart warmup (`[content_security.breaker] window_secs` after start);
- the rollout bucket (FNV-1a of site, client address and `rollout_salt`, so a
  client stays in or out of the rollout);
- the circuit breaker;
- the site's `log_only_mode`;
- the blind-view guard (a block carried only by decoded or synthetic views is
  never enforced).

The lane itself must run: with `enabled = false` or `enforcement_mode = "off"`
in the config file, staged entries change nothing (the page says so).

"Detector" in this workflow means the attack family: it is the unit the lane
scores and enforces by. Single rule keys are switched on or off with
`rules_enabled` / `rules_disabled` in the config file.

## Versions, conflicts and rollback

Every change is a new row of `semantic_policy_versions` with the entries, the
administrator, the reason and the version it was made from. The newest row is
in force. Two changes made from the same version cannot both land: the second
gets `409 Conflict` and has to reload. A rollback is a new version too
(`action = rollback`, `rolled_back_to`), it restores the version before the
one in force or a named version, and it is refused without a reason.

The engine loads the newest version at start and on every rule reload, and a
change through the API applies to the request path at once. A version that
does not compile (an unknown family, written around the API) is logged and the
policy in force stays.

## Hits and labels

A **hit** is a semantic observation whose recommendation is `block` or `log`.
From migration `0022` on, every observation also records its primary family,
whether a block could enforce (`enforce_safe`) and what the request path did
(`effective_action`): a hit is **shadow** when the request went through and
**enforced** when it was blocked. Rows written before `0022` have none of the
three; their family is taken from their first signal and they count as shadow.

An administrator labels a hit `true_positive` or `false_positive` with an
optional note (up to 1000 characters); one label per hit, replaced by the next
one. Labels live in `semantic_observation_labels` and are deleted with their
observation by the observation retention window
(`storage.semantic_observation_retention_days`), so label what you want to
keep in mind before it ages out. The summary per site and family shows hits,
recommended blocks, shadow and enforced counts, label counts, precision
(true / labelled) and the mode in force.

## Preview

`POST /api/semantic-policy/preview` with a candidate change
(`{"change": {...}, "hours": 24}`) or an earlier version (`{"version": 12}`)
replays the newest hits (default 24 hours, at most 30 days, at most 20 000
rows) twice, under the policy in force and under the candidate, with the same
decision function the request path calls. The answer counts the rows that
change (`log->block`, `block->log`, ...), the blocks before and after, and per
site and family the rows moving to block, to log and to none, the false
positives that would be blocked and the true positives that would stop being
blocked, plus up to 50 changed rows.

What the replay cannot know is stated in the answer: it assumes the restart
warmup has elapsed and the breaker is closed (the worst case for a change that
widens enforcement), and rows recorded before `0022` carry no blind-view flag
and are replayed as enforceable (`approximated_rows`).

## API

| Route | Access | What it does |
|---|---|---|
| `GET /api/semantic-policy` | login | the version in force and applied, entries, the config file's posture, families, sites |
| `GET /api/semantic-policy/versions?limit=` | login | newest versions first |
| `GET /api/semantic-policy/hits?host_code=&family=&label=&outcome=&hours=&page=&page_size=` | login | hits with labels; `label` is `true_positive`, `false_positive` or `unlabelled`; `outcome` is `shadow` or `enforced` |
| `GET /api/semantic-policy/summary?host_code=&hours=` | login | per site and family |
| `PUT /api/semantic-policy/hits/{id}/label` | admin | `{"label": "false_positive", "note": "..."}` |
| `DELETE /api/semantic-policy/hits/{id}/label` | admin | remove the label |
| `POST /api/semantic-policy/preview` | admin | see above |
| `POST /api/semantic-policy/stage` | admin | `{"family", "mode", "rollout_bps", "sites": [...], "reason"}`; `mode = "inherit"` removes the entries; no sites means every site |
| `POST /api/semantic-policy/rollback` | admin | `{"to_version": n (optional), "reason": "..."}` |

Writes are refused on a cluster worker (the Main is the write entry), recorded
by the audit middleware, and recorded again with `semantic_policy.label`,
`.unlabel`, `.stage` and `.rollback` and the change and reason in `detail`.

## Clusters

The Main publishes the version in force as the policy kind `semantic_policy`
(`docs/cluster-guide.md`); workers apply it to their request path and report
its digest with their acknowledgement. Hits and labels stay in each node's
database; make labels, previews and changes on the Main.
