- **A crafted request can no longer exhaust the process's memory through the
  shell-syntax analyser.** A crafted input could exhaust memory in the
  shell-syntax analyser of the content-security lane: the third-party parser
  it uses never finished on certain inputs, and memory grew until the
  operating system killed the process. The lane is on by default and parses in
  `log_only` mode too, so any client able to send a request could take the
  whole proxy down. Such inputs are now recognised by a linear pre-check and
  never reach the parser; the field is still inspected by the structural
  command-injection checks, and the skip is counted as
  `prxwaf_budget_events_total{subsystem="lane2_detector",limit="input_cap"}`.
