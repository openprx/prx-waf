- **The built-in command-injection detector now accepts the blanks, line breaks
  and empty expansions a shell accepts around a command separator.** A command
  injected behind a value could reach the origin in a `text/plain` body, and in
  most cases in a query string, when the separator was padded with a long run of
  spaces or tabs, with a no-break or other Unicode space, a vertical tab, a form
  feed or a carriage return in front of it, or with a line break after it, or
  when the command name was prefixed or split by shell constructs that expand to
  nothing (unset positional or special parameters, plain or braced, and empty
  quote pairs) or by a backslash line continuation. These forms are now
  detected. French typography, space-padded CSV, CRLF text and the other benign
  samples in the test fixtures still pass. Some benign text is known to match: a
  `;`-separated row padded with a no-break, narrow no-break or ideographic space
  in which a cell named like a shell command follows directly; a value that
  starts with a number, version or path followed by such a space, a separator
  and a command name; a short value line ending in a separator followed by a
  line that holds only a command name; and text whose lines end in a bare
  carriage return, where a line opens with a separator and a command-like word.
  On input dense in no-break or other Unicode spaces the command-injection
  detector costs about the same as before or less; on other input it costs up
  to about 1 ms more per 64 KiB of body, most on input dense in shell parameter
  expansions, empty quote pairs or line continuations.
  Known limits. The signature layer does not tokenise input the way a shell
  does, and some padded or chained forms are still not detected: among them,
  blanks between the value and the separator in front of a command without a
  flag or path argument, Unicode spaces around the separator when the value is a
  plain word, a command chained behind a command name the rules do not list,
  some placements of empty expansions next to a separator, and a comment line or
  a line of Unicode spaces between the separator and the command.
