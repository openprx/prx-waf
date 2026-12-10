- **The admin UI's npm lockfile no longer carries known advisories outside vue-i18n.**
  `npm audit fix` (no `--force`) moved the transitive `follow-redirects`,
  `picomatch`, `source-map-js` and `postcss-selector-parser` packages to fixed
  releases and refreshed the in-range `vite` and `axios` patch levels. No direct
  dependency changed major version; the four remaining `vue-i18n` advisories
  need a major upgrade and are tracked separately.
