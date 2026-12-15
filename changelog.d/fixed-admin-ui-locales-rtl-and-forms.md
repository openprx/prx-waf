- **The admin UI is fully translated in every locale, lays Arabic out right to
  left, and its rate-limit and custom-rule forms are reachable by name.** Eight
  locales lacked the Semantic Observations page strings and showed them in
  English; a missing key now fails `npm run typecheck`. The single sign-on
  button no longer reads "Single sign-on" in English when no `display_name` is
  set. `<html lang>` and `dir` follow the chosen language, and the layout uses
  logical spacing, so the sidebar and table alignment mirror for Arabic. The
  CC Protection cards are named regions; the custom rule editor's Host and
  Priority fields are named by their labels alone, and the editor refuses a
  rule without a name or a condition without a value (a new rule saved
  untouched used to match every request on every host and block it).
