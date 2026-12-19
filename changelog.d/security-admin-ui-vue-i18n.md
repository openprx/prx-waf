- **Updated `vue-i18n` in the admin UI from `9.14.5` to `11.4.22`.** Resolves
  five upstream advisories (`CVE-2026-144409`, `CVE-2026-144408`,
  `CVE-2026-118257`, `CVE-2026-144406`, and `CVE-2026-118256`) and clears the
  corresponding Dependabot alerts; `skipLibCheck` is enabled in
  `web/admin-ui/tsconfig.app.json` for `vue-i18n`'s declaration compatibility
  with Vue 3.5 while keeping strict type-checking and locale parity checks on
  all admin UI sources.
