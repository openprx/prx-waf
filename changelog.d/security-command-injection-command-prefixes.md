- **The built-in command-injection detector now recognises a disguised command
  name behind the prefixes a shell reads in front of a command.** A command
  name split by shell quoting or empty expansions was recognised only right
  behind a separator, so a subshell or brace group, a pipeline negation, a
  variable assignment, a redirection or a command-modifier word (with its
  options) put in front of it let the same injection through, in a query
  string as well as in a body, a form field, a JSON member or a header. Behind
  any separator the detector now reads past these prefixes, nested and
  combined, before it reads the command word, and it removes the quoting a
  shell removes, ANSI-C quoting and backslash escapes included. A command name
  disguised by quoting, ANSI-C escapes or empty expansions matches wherever it
  stands. A command name quoted whole, or written with a backslash in front of
  its letters, matches behind a separator glued to the previous word when the
  value or its JSON string ends there or a background operator, a command
  substitution, a redirection or an option or path argument follows, so
  quoted lists, regular expressions and JSON escapes keep passing. The
  prefixes read behind one separator are bounded in number, in length and in
  the separators they may hold, so the detector stays linear in the input.
  Some benign text is known to match: a value that ends in a command name
  quoted whole or backslash-escaped right behind a separator glued to a word
  (a semicolon-separated list whose last item is a quoted tool name; the same
  list matched before when the name was not quoted), and a quoted command
  name in parentheses right behind such a separator.
  The command-injection detector costs about 0.1 to 0.3 ms more per 64 KiB on
  benign JSON and prose, and up to about 2 ms more per 64 KiB on input dense
  in separators followed by quoted words.
