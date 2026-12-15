- **The built-in command-injection detector now reads the prefixes a shell
  reads in front of a command at any count and length.** The subshells and
  brace groups, pipeline negations, variable assignments, redirections and
  command-modifier words (with their options) that stand between a separator
  and a command were read only within bounds on their number, their length
  and the separators they hold, so a command written behind a long enough
  run of them was not recognised, in a query string as well as in a body, a
  form field, a JSON member or a header. The detector now reads them at any
  count and length, and a run of them that it cannot read within its linear
  bound, because it overlaps an earlier long run, counts as a command. It
  also reads a redirection whose descriptor is a name in braces, recognises
  a command with a brace expansion glued to its name and an argument behind
  it inside a subshell, and reads past prefixes that hold a quoted part of
  punctuation glued into a word or a backslash in front of an `n` or `r`,
  behind which it recognises a command with an option, path or URL argument.
  This supersedes the previous release's statement that the prefixes are
  read within the same bounds as for a disguised command name; its statement
  that the detector asks the same of the command behind the prefixes as
  right behind the separator holds behind prefixes that hold no such quoted
  punctuation or backslash. Some benign text is known to match: a long list
  of assignments joined by escaped separators, followed by a word. The
  detector stays linear in the input.
