- **The built-in command-injection detector now accepts the blanks and line
  breaks a shell accepts around a separator, and the positional parameters it
  drops anywhere in a word.** A command behind more than four spaces or tabs
  (`127.0.0.1;      id`), behind a no-break space, vertical tab or CR in front
  of the separator (`127.0.0.1` + NBSP + `;id`, `127.0.0.1` + CR + `;id`), on
  the line after a separator (`127.0.0.1;` + line break + `id`), split by
  `$1`-`$9` at the start of a word, in a run or as a word of its own
  (`;$1whoami`, `w$1$2hoami`, `;$1 id`), or joined from pieces by `$!`,
  `${1}`, an empty quote pair or a backslash-newline (`;""id`) reached the
  origin in a `text/plain` body, and most of these also in a query string.
  French typography (a no-break space before `;` and a space after it),
  space-padded CSV and the other benign rows in the test fixtures still pass.
  Two shapes are known to match: a `;`-separated cell padded with a no-break,
  narrow no-break or ideographic space and followed directly by a cell named
  like a command (`Nom\u00a0;id\u00a0;email`), and a value that starts with a
  number or version followed by such a space, a separator and a command name
  (`2024\u00a0; ls`). A short value line ending in `;` followed by a line
  holding only a command word (`x=1;` + line break + `ls`) is now matched, as
  the same text without the `;` already was. On input dense in no-break or
  other Unicode spaces the command-injection detector costs within about 5% of
  what it did before; on other input it costs up to about 0.1 ms more per
  64 KiB of body.
  Known limits. The signature layer does not detect:
  - a space or tab between the value and the separator, in front of a command
    without a flag or path argument (`192.0.2.1 ;id`);
  - a Unicode blank before the separator with a blank after it, when the value
    does not end in a number, address or path (`host\u00a0; id`);
  - a command chained behind a command name the rules do not list
    (`;true;id`);
  - a positional parameter as its own word in front of `&&` (`;$1&&id`);
  - a comment line, or a line of Unicode blanks, between the separator and the
    command.
