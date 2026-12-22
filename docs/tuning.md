# Assisted tuning: suggestions with evidence, applied on approval

Sylvode WAF can suggest tuning changes from what it has already recorded: the
security events (stored as redacted under `[privacy]`), the true- and
false-positive labels operators put on them, and the API endpoint inventory
(see `docs/api-security.md`). A suggestion is only a proposal. Nothing
changes until a person approves it; an approved suggestion is applied as an
ordinary versioned change through the route that already exists for that
kind of change, and it can be reverted.

Suggestions are made by fixed, documented rules over counts. Nothing is
learned or trained, and no event leaves the node unless the optional advisor
below is configured.

The admin UI page is **Tuning Suggestions**; labels are set on **Security
Events**. The API is under `/api/tuning` and `/api/security-events/{id}/label`.

## Labels

`PUT /api/security-events/{id}/label` with
`{"label": "false_positive" | "true_positive", "note": "..."}` labels one
event; `DELETE` removes the label. A label belongs to the event: when the
event is deleted (retention, erasure) its label goes with it. Each label
change writes an `audit_log` row (`security_event.label`,
`security_event.unlabel`).

## Rules

Every rule reads the window `[tuning] window_hours` (default 168, one week).

| Kind | Made when | Change on approval |
|---|---|---|
| `crs_rule_override` | a CRS rule on one site has no hit labelled true positive and either (a) at least `min_false_positive_labels` hits labelled false positive, or (b) at least `min_hits` hits from at least `min_clients` clients, of which at most `max_other_rule_client_pct` % set off any other rule in the window | a rule override for that site with `action_override = "log"`: the rule still matches and is logged, but adds nothing to the anomaly score |
| `custom_rule_narrow` | an enabled custom rule (`and` conditions, no script) has at least `min_false_positive_labels` hits labelled false positive and none labelled true positive | a new version of the rule with one more condition, `path not_in_list [...]`, listing the paths (at most 20) whose hits are labelled false positive and never true positive |
| `api_add_route` | the inventory of a site with a document in force has an undocumented route with at least `min_endpoint_hits` requests seen over at least `min_endpoint_days` days | a new version of the site's OpenAPI document with the operation added (path parameters typed from the inventory's folding: `{int}` integer, `{uuid}` uuid, `{hex}`, `{token}`/`{str}` string), put in force as a new API policy version |

Not suggested: the CRS aggregate rule (`CRS-949110`), the API contract's own
rules (`API-SCHEMA-*`, tuned on the API Security page), CRS rules on hosts
declared only in the config file (an override can only be scoped to a host in
the database), rules already switched off or logging on that site, and custom
rules with `or` conditions or a script.

A candidate that matches an open suggestion refreshes its evidence. One
dismissed within `dismiss_days` (default 30), or applied and not reverted, is
not suggested again.

## What a suggestion shows

- **Evidence**: the window, hit and block counts, distinct clients and paths,
  the label counts, the first and last hit, the busiest paths with their
  counts and labels (paths redacted under `[privacy]`), and up to ten sample
  event ids to open on the Security Events page. Client addresses are never
  part of a suggestion.
- **Impact** (the suggestion's `impact` object): what the change would have
  done to the window, plus an `effect` sentence:
  - `crs_rule_override`: `events_in_window`, `blocks_in_window` and
    `blocks_avoided_at_most`, the blocks the rule caused (an upper bound, as
    other rules could still have reached the threshold);
  - `custom_rule_narrow`: `events_in_window`, and `events_excluded` and
    `blocks_excluded`, the hits and blocks on the excluded paths;
  - `api_add_route`: `requests_in_inventory`, `unknown_endpoint_violations`
    (the violations that stop), `unknown_endpoint_mode` and `mode_after`.
- **Change**: exactly what applying it does, as JSON.

## Approval, apply and revert

| Route | Permission | What it does |
|---|---|---|
| `GET /api/tuning/suggestions` | `site_events` | the suggestions of the sites the caller can read (`host_code`, `status`, `kind`, `page`, `page_size`) |
| `GET /api/tuning/suggestions/{id}` | `site_events` on its site | one suggestion |
| `POST /api/tuning/generate` | `site_policy_write` | run the rules now, for `{"host_code": "..."}` or, with a global role, every site |
| `POST /api/tuning/suggestions/{id}/apply` | `site_policy_write` on its site (`policy_write` for `crs_rule_override`) | approve and apply |
| `POST /api/tuning/suggestions/{id}/dismiss` | `site_policy_write` on its site | decline |
| `POST /api/tuning/suggestions/{id}/revert` | as for apply; a reason is required | undo an applied suggestion |
| `PUT`/`DELETE /api/security-events/{id}/label` | `site_policy_write` on the event's site | label or unlabel an event |

Applying goes through the existing change path of each kind, with its checks:

- `crs_rule_override` through the rule override upsert (`/api/rules/overrides`),
  reloaded at once and published to cluster workers as `rule_overrides`;
  the previous override of that rule on that site, if any, is kept with the
  suggestion;
- `custom_rule_narrow` through the custom rule update with the rule version
  the suggestion was made from (a rule changed since: `409`, generate again),
  compiled by the engine before it is stored;
- `api_add_route` stores the new document version and a new API policy
  version (action `suggestion`) from the version the suggestion was made
  against (another document in force since: `409`).

Revert restores what was there: the previous override (or none), the
previous rule conditions as a newer rule version, or the API policy version
in force before. A revert is refused with `409` when the change was itself
changed meanwhile (rule version, API policy head); undo it on that object's
page then. The usual history and rollback of each kind (rule override
history, custom rule versions, API policy versions) still apply.

In a cluster, labels and suggestions live in the main node's database and
the routes run there; an applied change reaches the workers the way that
kind of change always does (policy kinds `rule_overrides` and `api_policy`,
custom rule sync).

Applying can be put under two-person approval: add `"tuning.apply"` to
`[approvals] actions`; the apply then answers `202` and runs once a second
person approves it. Apply, dismiss, revert and generate write `audit_log`
rows (`tuning.apply`, `tuning.dismiss`, `tuning.revert`, `tuning.generate`)
with the site, the user, the reason and the change.

## Configuration

```toml
[tuning]
enabled = true                  # run the rules every interval_mins
interval_mins = 60              # 10..=1440
window_hours = 168              # 24..=2160
min_hits = 50
min_clients = 10
min_false_positive_labels = 3
max_other_rule_client_pct = 10
min_endpoint_hits = 100
min_endpoint_days = 3
dismiss_days = 30

[tuning.advisor]
enabled = false
url = ""                        # https endpoint you run
timeout_secs = 10
```

`POST /api/tuning/generate` works whether `enabled` is on or off.

## The optional advisor

Off by default. When `[tuning.advisor] enabled = true`, each **new**
suggestion is posted as JSON to `url`:

```json
{
  "schema": "prx-waf.tuning.suggestion.v1",
  "kind": "crs_rule_override",
  "title": "...",
  "evidence": { "...": "redacted counts, paths and sample ids, no client addresses" },
  "impact": { "...": "..." },
  "change": { "...": "..." }
}
```

An answer `{"note": "..."}` (or plain text), at most 64 KiB, is stored as the
suggestion's advisor note (control characters dropped, at most 2000
characters) and shown with it. The advisor cannot change a suggestion, apply
or dismiss it; redirects are not followed; a failure or timeout is logged and
the suggestion stands as made. The endpoint is yours to choose and run; the
WAF sends nothing anywhere else.

## Limits of the pilot

- Rule overrides have no path scope, so a CRS suggestion covers the whole
  site, softened to `log` rather than switched off.
- The impact of a CRS or custom rule change is counted from stored events
  (blocks the rule caused, hits on excluded paths); the B05 replay preview
  covers semantic observations only.
- An added API operation documents its path parameters only; refine it in the
  document (query, headers, body) before switching the route to `enforce`.
