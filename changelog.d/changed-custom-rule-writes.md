- **Custom rules are checked before they are stored, can be edited, and every
  write says whether the engine took it.** `POST /api/custom-rules` stored a
  rule first and added it to the engine only if it converted, answering
  success either way: a rule with a regex that does not compile was stored,
  reported created and never enforced. Create and the new
  `PUT /api/custom-rules/{id}` now run the engine's validator (conditions,
  regexes, script compilation and dry run) before writing; an invalid rule is
  a `400` with the validator's message and nothing is stored. The written row
  is converted to the engine's form inside the write's transaction, so a row
  the engine refuses is rolled back (`422`). Rules carry a `version` (new
  migration `0017_custom_rule_version.sql`, existing rows start at 1, every
  update and enable toggle increments it); `PUT` takes the complete definition
  plus an optional `expected_version` and answers `409` when the stored rule
  has moved on. A failed update leaves the previous version stored and
  enforced. Create, update and list answers carry `runtime`: `applied`,
  `version` and, when not applied, the `reason`; delete answers with the
  deleted rule's id, name and version and `runtime.removed`. **Upgrade note:**
  a stored rule that no longer compiles is still left out of the engine at
  startup and reload, but it is now listed with `runtime.applied = false` and
  the reason, and the reload logs how many stored rules are not enforced; check
  `GET /api/custom-rules` after upgrading and fix or delete those rules. Cluster
  workers receive the version with each synced rule and apply it through the
  same conversion, recording the same status. `applied` describes the node that
  answered; on a main node it reflects the rules that node loaded.
