- **The admin UI's npm lockfile no longer carries known advisories outside vue-i18n.**
  `npm audit fix` (no `--force`) moved the transitive `follow-redirects` (1.16.3),
  `picomatch` (2.3.2), `source-map-js` (1.3.0) and `postcss-selector-parser`
  (6.1.6) packages to fixed releases, and moved `vite` from 8.3.0 to 8.4.2, a
  minor update within its existing range. `axios` is unchanged at 1.20.0. No
  direct dependency changed major version. Five `vue-i18n` advisories remain
  (GHSA-8rc2-428q-7ww3, GHSA-83rm-6c8r-g728, GHSA-786j-gfwp-vhm5,
  GHSA-9qc3-h48f-7h96, GHSA-mp7h-j8pr-w35w); the `vue-i18n` major upgrade will
  address them. None is reachable in the admin UI as built: it uses no
  `escapeParameter`, no `v-html` and no `merge*` calls.
