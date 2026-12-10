#!/usr/bin/env bash
# Seal fuzz crash output to the maintainers' age public keys.
#
# The Fuzz workflow runs on a public repository, so its logs and artifacts are
# public. A crashing input, its hash, its file name and the panic text that often
# quotes it must never reach either. This script is the only way fuzz output
# leaves the runner:
#
#   fuzz-seal.sh classify <log>      print one word: crash|oom|timeout|leak|other
#   fuzz-seal.sh seal crash          tar artifacts + log -> fuzz-crash-<target>-<run>.tar.age
#   fuzz-seal.sh seal corpus         tar the grown corpus -> fuzz-corpus-<target>-<run>.tar.age
#   fuzz-seal.sh self-test           prove the above on a fixture and a throwaway key
#
# Fail closed: a missing or empty recipients file, or any tar/age failure, makes
# the command exit non-zero and removes the output directory, so nothing can be
# uploaded. Nothing printed here carries input bytes, input-derived names or
# fuzzer output; only fixed words, the target name, the run id and the SHA-256
# of the ciphertext.
#
# Environment (seal):
#   TARGET, RUN_ID         the matrix target and github.run_id
#   OUT_DIR                where the .age file is written (cleared on failure)
#   FUZZ_RECIPIENTS        recipients file (default: .github/fuzz-recipients.txt)
#   FUZZ_ROOT              repository root (default: derived from this script)
#   FUZZ_LOG_DIR           where the fuzz log and failure marker live
#                          (default: $RUNNER_TEMP)
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="${FUZZ_ROOT:-$(cd "$script_dir/../.." && pwd)}"
recipients="${FUZZ_RECIPIENTS:-$root/.github/fuzz-recipients.txt}"
log_dir="${FUZZ_LOG_DIR:-${RUNNER_TEMP:-}}"

die() { echo "fuzz-seal: $*" >&2; exit 1; }

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# Same line rules as age's recipients parser: a line is skipped only if it is
# empty or starts with `#` in column 0; every other line must be a recipient.
# An indented comment or a whitespace-only line is a recipient to age, and a
# malformed one, so it is rejected here as well.
validate_recipients() {
  [ -f "$recipients" ] || die "recipients file is missing"
  local lines bad
  lines="$(grep -v -E '^(#.*)?$' "$recipients" || true)"
  [ -n "$lines" ] || die "recipients file has no recipient"
  bad="$(printf '%s\n' "$lines" | grep -v -E '^age1[0-9a-z]+$' || true)"
  [ -z "$bad" ] || die "recipients file has a line that is not an age1 recipient"
}

# Fixed vocabulary only; the matched line is never echoed.
classify() {
  local log="$1"
  if [ ! -f "$log" ]; then echo other; return 0; fi
  if grep -a -q -E 'ERROR: libFuzzer: out-of-memory|out-of-memory \(malloc' "$log"; then echo oom
  elif grep -a -q -E 'ERROR: libFuzzer: timeout' "$log"; then echo timeout
  elif grep -a -q -E 'ERROR: LeakSanitizer' "$log"; then echo leak
  elif grep -a -q -E 'ERROR: libFuzzer: (deadly signal|fuzz target exited)|ERROR: AddressSanitizer|panicked at' "$log"; then echo crash
  else echo other
  fi
}

dir_nonempty() {
  [ -d "$1" ] && [ -n "$(find "$1" -mindepth 1 -print -quit 2>/dev/null)" ]
}

# seal_tar <out.tar.age> <tar args...>: the tar stream goes straight into age,
# so no plaintext tarball is written. tar's stderr is dropped because its
# errors name the files, and crash file names are derived from the input.
seal_tar() {
  local out="$1"; shift
  local part="${out}.partial"
  if ! { tar -cf - "$@" 2>/dev/null | age -R "$recipients" -o "$part"; }; then
    rm -f "$part" "$out"
    return 1
  fi
  mv "$part" "$out"
}

require_env() {
  local v
  for v in "$@"; do
    [ -n "${!v:-}" ] || die "$v is not set"
  done
}

cmd_seal() {
  local kind="${1:-}"
  require_env TARGET RUN_ID OUT_DIR
  case "$TARGET" in *[!a-z0-9_]*|'') die "unexpected target name" ;; esac
  case "$RUN_ID" in *[!0-9]*|'') die "unexpected run id" ;; esac
  command -v age >/dev/null 2>&1 || die "age is not installed"
  validate_recipients
  mkdir -p "$OUT_DIR"

  local out
  case "$kind" in
    crash)
      [ -n "$log_dir" ] || die "FUZZ_LOG_DIR or RUNNER_TEMP is not set"
      local art="${FUZZ_ART_DIR:-$root/fuzz/artifacts/$TARGET}"
      local log="fuzz-${TARGET}.log"
      local marker="$log_dir/fuzz-${TARGET}.failed"
      if ! dir_nonempty "$art" && [ ! -e "$marker" ]; then
        echo "nothing to seal for ${TARGET}"
        return 0
      fi
      out="$OUT_DIR/fuzz-crash-${TARGET}-${RUN_ID}.tar.age"
      local args=()
      if dir_nonempty "$art"; then
        [ "$(basename "$art")" = "$TARGET" ] && [ "$(basename "$(dirname "$art")")" = artifacts ] \
          || die "artifact directory must be artifacts/<target>"
        args+=(-C "$(dirname "$(dirname "$art")")" "artifacts/$TARGET")
      fi
      [ -f "$log_dir/$log" ] && args+=(-C "$log_dir" "$log")
      [ "${#args[@]}" -gt 0 ] || { echo "nothing to seal for ${TARGET}"; return 0; }
      seal_tar "$out" "${args[@]}" || { rm -rf "$OUT_DIR"; die "sealing failed; nothing was written"; }
      # Plaintext leaves the runner only as ciphertext; drop it now.
      rm -rf "$art" "${log_dir:?}/$log" "$marker" 2>/dev/null || true
      ;;
    corpus)
      local corpus="${FUZZ_CORPUS_DIR:-$root/fuzz/corpus/$TARGET}"
      if ! dir_nonempty "$corpus"; then
        echo "no corpus to seal for ${TARGET}"
        return 0
      fi
      out="$OUT_DIR/fuzz-corpus-${TARGET}-${RUN_ID}.tar.age"
      seal_tar "$out" -C "$(dirname "$corpus")" "$(basename "$corpus")" \
        || { rm -rf "$OUT_DIR"; die "sealing failed; nothing was written"; }
      # The corpus directory stays: the cache step saves it after this.
      ;;
    *) die "usage: fuzz-seal.sh seal crash|corpus" ;;
  esac
  echo "sealed $(basename "$out") sha256=$(sha256_of "$out")"
}

hex_of() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }

cmd_self_test() {
  command -v age >/dev/null 2>&1 || die "self-test needs age"
  command -v age-keygen >/dev/null 2>&1 || die "self-test needs age-keygen"
  validate_recipients
  local base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
  local work
  work="$(mktemp -d "${base%/}/fuzz-seal-selftest.XXXXXX")"
  # shellcheck disable=SC2064
  trap "rm -rf '$work'" EXIT

  local marker
  marker="FUZZ-SEAL-CANARY-${RANDOM}${RANDOM}${RANDOM}-$$"
  local marker_hex marker_b64
  marker_hex="$(hex_of "$marker")"
  marker_b64="$(printf '%s' "$marker" | base64 | tr -d '\n')"

  # Throwaway post-quantum identity, and a recipients file that holds it next to
  # the committed one, so a malformed committed file fails here too.
  age-keygen -pq -o "$work/id.txt" 2>/dev/null
  age-keygen -y "$work/id.txt" > "$work/throwaway.pub"
  grep -q '^age1pq1' "$work/throwaway.pub" || die "self-test: throwaway key is not post-quantum"
  { cat "$recipients"; echo; cat "$work/throwaway.pub"; } > "$work/recipients.txt"

  local target=selftest run=1234567890
  mkdir -p "$work/fuzz/artifacts/$target" "$work/fuzz/corpus/$target" "$work/logs"
  printf '%s\n' "$marker" > "$work/fuzz/artifacts/$target/crash-0123456789abcdef"
  printf 'panicked at input %s\n' "$marker" > "$work/logs/fuzz-$target.log"
  printf '%s\n' "$marker" > "$work/fuzz/corpus/$target/unit1"
  : > "$work/logs/fuzz-$target.failed"
  cp "$work/logs/fuzz-$target.log" "$work/log.copy"

  local kind out_dir output f
  for kind in crash corpus; do
    out_dir="$work/out-$kind"
    output="$(FUZZ_RECIPIENTS="$work/recipients.txt" FUZZ_ROOT="$work" FUZZ_LOG_DIR="$work/logs" \
      TARGET="$target" RUN_ID="$run" OUT_DIR="$out_dir" "${BASH_SOURCE[0]}" seal "$kind" 2>&1)" \
      || { echo "$output" >&2; die "self-test: seal $kind failed"; }
    for needle in "$marker" "$marker_hex" "$marker_b64"; do
      case "$output" in *"$needle"*) die "self-test: seal $kind output contains crash bytes" ;; esac
    done
    [ "$(find "$out_dir" -type f | wc -l | tr -d ' ')" = 1 ] || die "self-test: expected one file in $kind output"
    f="$out_dir/fuzz-$kind-$target-$run.tar.age"
    [ -f "$f" ] || die "self-test: $kind output has the wrong name"
    if grep -a -q -F "$marker" "$f"; then die "self-test: marker visible in $kind ciphertext"; fi
    age -d -i "$work/id.txt" -o "$work/plain-$kind.tar" "$f" || die "self-test: $kind did not decrypt"
    mkdir "$work/x-$kind"
    tar -xf "$work/plain-$kind.tar" -C "$work/x-$kind"
    if [ "$kind" = crash ]; then
      [ "$(cat "$work/x-$kind/artifacts/$target/crash-0123456789abcdef")" = "$marker" ] \
        || die "self-test: crash file did not round-trip"
      cmp -s "$work/x-$kind/fuzz-$target.log" "$work/log.copy" || die "self-test: log did not round-trip"
      [ ! -e "$work/fuzz/artifacts/$target" ] || die "self-test: plaintext artifacts were not removed"
    else
      [ "$(cat "$work/x-$kind/$target/unit1")" = "$marker" ] || die "self-test: corpus did not round-trip"
    fi
  done

  # Fail closed: an empty or missing recipients file must write nothing.
  mkdir -p "$work/fuzz/artifacts/$target"
  printf '%s\n' "$marker" > "$work/fuzz/artifacts/$target/crash-0123456789abcdef"
  printf '# comments only\n' > "$work/empty.txt"
  local bad
  for bad in "$work/empty.txt" "$work/missing.txt"; do
    if FUZZ_RECIPIENTS="$bad" FUZZ_ROOT="$work" FUZZ_LOG_DIR="$work/logs" TARGET="$target" \
        RUN_ID="$run" OUT_DIR="$work/out-bad" "${BASH_SOURCE[0]}" seal crash >/dev/null 2>&1; then
      die "self-test: seal succeeded without recipients"
    fi
    [ -z "$(find "$work/out-bad" -name '*.age' 2>/dev/null)" ] || die "self-test: output exists without recipients"
  done

  # age itself fails: a line that passes the validator but is not a valid key.
  # The seal must exit non-zero and leave nothing to upload.
  printf '# malformed\nage1qqqqqqqqqqqqqqqqqqqq\n' > "$work/malformed.txt"
  if FUZZ_RECIPIENTS="$work/malformed.txt" FUZZ_ROOT="$work" FUZZ_LOG_DIR="$work/logs" TARGET="$target" \
      RUN_ID="$run" OUT_DIR="$work/out-age-fail" "${BASH_SOURCE[0]}" seal crash >/dev/null 2>&1; then
    die "self-test: seal succeeded although age failed"
  fi
  [ ! -e "$work/out-age-fail" ] || die "self-test: output left behind after an age failure"
  [ -f "$work/fuzz/artifacts/$target/crash-0123456789abcdef" ] || die "self-test: plaintext removed although sealing failed"

  # Classifier: fixed vocabulary, never the matched line.
  local c
  for c in "oom:ERROR: libFuzzer: out-of-memory (used: 4097Mb; limit: 4096Mb)" \
           "timeout:ERROR: libFuzzer: timeout after 25 seconds" \
           "leak:ERROR: LeakSanitizer: detected memory leaks" \
           "crash:ERROR: libFuzzer: deadly signal" \
           "other:error: could not compile"; do
    printf '%s\n' "${c#*:}" > "$work/c.log"
    [ "$(classify "$work/c.log")" = "${c%%:*}" ] || die "self-test: classify ${c%%:*} failed"
  done
  echo "fuzz-seal self-test passed"
}

case "${1:-}" in
  classify) classify "${2:?usage: fuzz-seal.sh classify <log>}" ;;
  seal) shift; cmd_seal "$@" ;;
  self-test) cmd_self_test ;;
  *) die "usage: fuzz-seal.sh classify <log> | seal crash|corpus | self-test" ;;
esac
