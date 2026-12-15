- **Tuning suggestions with evidence, applied only on approval and
  revertible (pilot).** Operators label security events as true or false
  positive (Security Events page, `PUT /api/security-events/{id}/label`).
  Fixed, documented rules over the stored (redacted) events, the labels and
  the API endpoint inventory suggest: a CRS rule override to `log` for a site
  where the rule's hits are labelled false positive or come from clients
  that set off nothing else; excluding the false-positive paths from a custom
  rule; documenting an undocumented API route with steady traffic. Each
  suggestion carries its evidence (window, counts, labels, busiest paths,
  sample event ids, no client addresses) and an impact estimate. Applying
  one goes through the existing change path of its kind (rule override,
  custom rule version, API policy version) and can be put under two-person
  approval as `tuning.apply`; a revert with a reason restores the previous
  state; dismissed suggestions are not made again for `dismiss_days`. Every
  decision is in the audit log. Nothing is learned or trained; an optional
  advisor endpoint, off by default, can add notes from the redacted
  evidence. New `[tuning]` section, migration 0026, admin page "Tuning
  Suggestions"; see `docs/tuning.md`.
