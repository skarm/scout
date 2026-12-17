# Validation

English · [Русский](validation.ru.md)

Run from the project root. Full checks require [native dependencies](native-build.md).

## Tests

```sh
make test-core
make test
make race
make host-test
```

`test-core` checks the reduced build and unavailable backends. `test` and `race`
exercise native parsers and signatures. `host-test` requires Node.js and checks host
adapters against SDK fixtures and the real CLI. CI uses Node.js 24.
Go tests do not require Python.

Make test targets use `-vet=off`; linting runs separately.

## CLI

Run these checks locally when changing commands, flags, compatibility rules,
generators or CLI documentation. Standard test targets, CI and release workflows
do not run them.

- `make check-cli` needs only Go and Make. It checks help, option compatibility,
  documentation examples, the generated reference, both JSON schemas and all
  three completion scripts against the registry.
- `make check-cli-full` runs the fast checks once and also tests both binaries,
  enumerates check selections and exercises completions in Bash, Zsh and Fish.
  It requires native dependencies and all three shells.

After editing the registry, run `make generate-cli` and review the diff before
running the full check. Neither check rewrites published files. The tests parse
shell examples from the guides without executing them.

## Binary and recorded evidence

```sh
make releasecheck
make acceptance
```

`releasecheck` checks the built binary's linkage, metadata and native self-tests.
`acceptance` verifies the integrity of recorded capture IDs, replay, release checks
and adjudicated observation changes in `testdata/provenance/scout-current-review.json`.
It checks the saved measurement, not whether today's source files match that run.
Native acceptance also replays the 76 reviewed captures with the current scanner.
Each input ID has a separate subtest. It checks state, coverage, decision and
the full set of observations, including duplicate counts and byte ranges,
against [fixed expectations](../../testdata/acceptance/reviewed-cases.json).

Code and comment edits do not require refreshing receipts. Source hashes remain
metadata identifying the measured revision. An explicit `scout-dev provenance verify --manifest testdata/provenance/scout-current-review.json --current-sources` audit checks the current checkout
when needed. Generate a new
measurement through the [provenance commands](commands.md#source-bound-provenance)
when intentionally updating evidence. Inputs under `testdata/` survive `make clean`.

## Lint

```sh
make lint
```

The default matrix covers core builds for `darwin/arm64`, `linux/amd64`,
`freebsd/amd64` and `windows/amd64`, plus host non-CGO and native builds.
Every run includes the `acceptance` tag. Change the matrix with `LINT_PLATFORMS`.
Individual targets are `lint-core`, `lint-nocgo` and `lint-native`.

## Interpreting results

Regression tests and scripted providers check implementation behavior. They do not
measure live-model quality or independent detection accuracy. See
[evaluation](evaluation.md) and [knowledge runtime checks](../reference/knowledge-runtime.md).
Real-host and target-platform compatibility require separate acceptance.

## Release candidate checklist

Record the commit, tool versions, platform and results for each candidate.
Keep skipped checks and their reasons in the release notes until resolved.

- [ ] Check the [1.x contracts](../reference/compatibility.md). Run
  `go test -tags=coreonly ./tests/api ./internal/commands/cli ./policy ./mcp ./rulepack`.
  Include the v0.11.0 checkpoint, baseline and report fixtures, both MCP tools,
  and CLI exit codes. An incomplete scan returns 2 even when the decision is Block.
- [ ] Run the test, lint, host and acceptance targets above. Verify the approved
  receipt against its measured sources. Record any new replay differences separately.
- [ ] Run the [native memory checks](commands.md#tree-sitter-memory-checks).
  Review cancellation, concurrent shutdown, resource limits and retained results.
- [ ] Run the [release workflow](../../.github/workflows/release.yml) manually
  with `all` on the candidate commit. Collect native test, race, acceptance and
  releasecheck results for macOS arm64, Linux amd64 and Windows amd64. A cross-build
  alone does not establish runtime compatibility.
- [ ] Check `go mod verify`, native dependency versions and the distribution of
  applicable third-party notices against [NOTICE](../../NOTICE). The Go module
  inventory in releasecheck does not cover all native dependencies.
- [ ] Verify all three archive names and checksums in `SHA256SUMS`. On each target
  extract the archive and check the version, `doctor` and the offline plain-text
  scan. Document migration steps, host integrations tested and known limitations.
  A manual workflow run does not publish a release.
