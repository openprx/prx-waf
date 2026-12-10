- **The built-in command-injection detector now catches a command chained
  behind a value that holds spaces, options or quotes.** It recognised a
  command after a separator only when a single unbroken word stood in front
  of the separator, so a second word, an option or a quote in front of the
  separator let the same injection through, in a query string as well as in
  a body, a form field, a JSON member or a header. Where the separator
  directly follows the last word of such a value, the detector now
  recognises a command name that ends the value, a command with an option
  or path argument, and a command name quoted whole. Right behind any
  separator, whatever precedes it, it recognises a command name split by
  shell quoting or empty expansions, also when a pipe, an equals sign or a
  hyphen follows it directly. It also detects a separator that follows a
  number or address behind an invisible character (a control character, a
  zero-width character, a soft hyphen or a byte-order mark), as it already
  did behind a no-break space.
  Some benign text is known to match: a value that ends in a command name
  right behind a separator glued to a word (a semicolon-separated list of tool
  or language names, which already matched when the list opened the value); a
  lower-case semicolon-separated row with a cell named like a command after
  its first cell, such as a CSV header (the same row matched before when that
  cell came second; a capitalised header passes); and a phrase followed by a
  lone pipe or a line break and a single word named like a command at its
  end; a shell command line with an option or path behind a semicolon glued
  to the previous word; and a number or address followed by an invisible
  formatting character, such as a bidirectional mark, and a separator with
  spaces around it, then a word named like a command.
  The command-injection detector costs about 0.3 ms more per 64 KiB on benign
  JSON and prose, and up to about 3 ms more per 64 KiB on input dense in
  separators followed by quoted or expanded words.
