- **The built-in command-injection detector now recognises a command written
  plainly behind the prefixes a shell reads in front of a command.** A command
  written plainly behind a separator was recognised only when nothing stood
  between the separator and the command: a subshell or brace group, a pipeline
  negation, a variable assignment, a redirection or a command-modifier word
  (with its options) in between took it out of detection, in a query string as
  well as in a body, a form field, a JSON member or a header. Its general
  command pattern now reads past these prefixes, nested and combined and within
  the same bounds as for a disguised command name, and asks the same of the
  command behind them as it asks of a command written plainly right behind the
  same separator and the same preceding text. Inside a subshell it reads the
  command more strictly, so that the parameter list of a closure or lambda in
  code is not taken for one. A command-modifier word with the option that makes
  it only describe the command behind it now ends the prefixes, for a disguised
  command name as well, since nothing runs there and CI scripts write it before
  tool names. Header blocks, lists of strings in JSON and in code, and the
  parameter lists of closures and lambdas in code keep passing.
  Some benign text is known to match, all of it text whose form without the
  prefixes or the parentheses already matched: a parenthesised phrase or
  expression that starts with a command name, right behind a separator or a
  pipe that follows the first word of the value, an assignment, a number or a
  path; a command name closed by such a parenthesis there; a stream variable in
  code named after a command with a trailing dollar sign, in parentheses behind
  such a separator; and a shell command line in a Makefile, CI script or similar
  with such a prefix in front of its command.
  The command-injection detector costs about 0.15 to 0.6 ms more per 64 KiB on
  most input measured, and up to about 1.6 ms more per 64 KiB on input dense in
  separators followed by a subshell parenthesis or in escaped separators inside
  assignment words or behind pipes; the costliest input measured costs about 10
  percent more than before.
