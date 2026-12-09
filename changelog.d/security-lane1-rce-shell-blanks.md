- **The built-in command-injection detector now accepts the blanks and line
  breaks a shell accepts around a separator, and the positional parameters it
  drops anywhere in a word.** A command behind more than four spaces or tabs
  (`127.0.0.1;      id`), behind a no-break space or vertical tab in front of
  the separator (`127.0.0.1` + NBSP + `;id`), on the line after a separator
  (`127.0.0.1;` + line break + `id`), or split by `$1`-`$9` at the start of a
  word or in a run (`;$1whoami`, `w$1$2hoami`) reached the origin in a
  `text/plain` body, and most of these also in a query string. French
  typography, padded CSV, multi-line `;` lists and `$1` placeholders in text
  still pass. A short value line ending in `;` followed by a line holding
  only a command word (`x=1;` + line break + `ls`) is now matched, as the same
  text without the `;` already was. The detector costs the same as before on
  every input measured, except text made of positional parameters only, which
  costs about 11% more (1.5 ms per 64 KiB).
  Known limit: a space or tab between the value and the separator, in front of
  a bare command with no flag or path argument (`127.0.0.1 ;id`), is still not
  matched by this detector, because ordinary prose has the same shape
  (`name ; id`).
