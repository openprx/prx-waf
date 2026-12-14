- **The CRS and Lane 2 regression gates no longer let one bucket pay for
  another.** The CRS gate compared only the total of failed tests with the
  baseline plus 5, so three new over-blocks passed when three missed
  detections were fixed. It now gates each failure bucket (over-block,
  missed-detection, not-implemented, paranoia-scope, harness) against its
  own baseline count plus `bucket_tolerance` (2 / 2 / 0 / 0 / 1 in
  `tests/ftw/baseline.json`), keeps the total gate, and prints the per-test
  diff (new failures, new passes, bucket moves) once the baseline records the
  failing test ids; `tests/ftw/baseline_gate.py record` writes them from the
  CI report artifacts. The Lane 2 corpus gate (`tests/lane2/gate.py`) now
  gates every attack family's detections and each false-positive bucket
  (`fp-log`, `fp-block`) besides the totals, and lists the benign cases that
  entered or left a false-positive bucket (and, once recorded, the attacks
  newly detected or missed). The Lane 2 README's totals and per-family
  detection columns are generated from its baseline like the CRS tables, and
  both gates have unit tests in CI. Detection behaviour is unchanged.
