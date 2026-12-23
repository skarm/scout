# Acceptance inputs

`upstream-inputs.jsonl.gz` contains the fixed corpus of 14,930 captured inputs.
Treat captured code as scanner data; never execute it.

`make acceptance` checks the corpus digest and input IDs pinned in
`tests/acceptance/provenance_test.go` against the
[current receipt](../provenance/scout-current-review.json).

Keep new run outputs in `.work/`; replace accepted results in
`testdata/provenance/current/`.

## Reviewed replay cases

The native acceptance suite replays the 76 changed input IDs from the review
of `34fd8e5`. The inputs stay in the pinned archive. For each ID,
`reviewed-cases.json` stores the current reviewed expectations. The original
state, coverage and decision came from the 30-second replay
(compressed SHA-256 `022a54732d21fb661f897e3661739aeba77c3cdd7a74a663f1605068dae61fdd`).
The three encoded hook cases now include the static shell findings mapped
to the captured Base64 tokens and require complete static coverage.
Review changes to these expectations individually. The test reads no local
measurement files and does not update the expectations.
