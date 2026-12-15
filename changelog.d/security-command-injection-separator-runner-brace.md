- **The built-in command-injection detector now recognises three more ways of
  writing a command behind a separator.** A command written with blanks in
  front of the separator (`;`, `&`, `&&`, `||`, or a pipe behind a value-like
  head), behind a head of several words or behind an earlier command, was
  recognised only in some carriers and for some arguments; the detector now
  recognises it in every carrier when the command carries an argument that
  looks like a command's (a flag, a path, a dot or home path, a dotted file
  or host name, or an address behind a network command). A command written
  behind a word that runs the command behind it (shell builtins, programs
  that execute their operands, and shell keywords that a command follows)
  was not read past that word; the detector now reads each such word with its
  options, operands and quoted command strings, and an option that only
  describes a command ends the reading. A command name built by brace
  expansion, or with an unset braced parameter inside it, was not
  recognised; the detector now reads such a word as the shell's first
  expansion word, and a whole command written as one brace list counts when
  one alternative is empty, the name is one that only a command has, or the
  other alternatives form a command-like argument. Some benign text is known
  to match: a shell command line written with blanks around its separators
  in which a command carries such an argument, and a brace list in text
  whose first alternative is a name only a command has. The detector stays
  linear in the input.
