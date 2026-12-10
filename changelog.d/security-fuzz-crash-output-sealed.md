- **The Fuzz workflow no longer publishes crash inputs.** Its logs and
  artifacts are readable by anyone, and a crash used to print the input (hex,
  ASCII and Base64) into the run log and upload the raw `crash-*` file, so a
  reproducer for an unfixed bug was public for as long as the run was kept.
  Fuzzer output now goes to a file on the runner, and the only thing uploaded is
  one tarball of that log and the crash inputs, encrypted with age to the
  maintainers' public keys in `.github/fuzz-recipients.txt`, as
  `fuzz-crash-<target>-<run id>.tar.age`.
  The public log shows one word for the failure class, and the soak-failure
  issue names only the target and run. If no recipient is configured or
  encryption fails, nothing is uploaded and the job fails. A self-test runs on
  every job.
