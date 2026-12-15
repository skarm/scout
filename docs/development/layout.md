# Repository layout

English · [Русский](layout.ru.md)

Scout has a root Go module and a separate training module in `internal/dev/trainskill`.
Run its tests separately with `go -C internal/dev/trainskill test -mod=readonly ./...`.
Public packages are `scout`, `report`, `policy`, `baseline`,
`review`, `fetch`, `osv`, `knowledge`, `rulepack` and `mcp`.

- `cmd/scout` and `cmd/scout-dev` are the public and developer entry points.
- `internal/capture` builds the inventory. `internal/syntax` parses captured sources and owns their coordinates.
- `internal/artifactpath` checks portable relative paths and namespace collisions across capture, Git fetch and evaluation.
- `internal/analysis` orchestrates checks and limits. `internal/signatures` owns native signature checks.
- `internal/commands` owns CLI parsing, configuration and output. `internal/discovery` inventories installed components.
- `internal/distribution` owns integration exports, registry snapshots and attestation checks.
- `internal/dev` contains build, evaluation, replay and release tooling.

[Architecture and trust boundaries](architecture.md)

## Code ownership

Language semantics belong to `internal/analysis/languages/<language>`; parsing and
coordinates belong to `internal/syntax`. Language packages export
`Rules() []check.Analyzer` and do not import each other or the common registry.
`analyzer` assembles the catalog, coordinates preparation quotas, and owns shared
text and instruction checks. `configuration` owns structured agent, plugin and MCP
checks and their context binding. `supplychain` owns dependency and source
declaration checks and the preparation of derived source declarations. Rule
contracts and facts belong to `check`. Quotas belong to `analysisbudget`.
Consumers use check contracts directly from `check`. Filename-based display
surfaces live in `syntax/filetype`; they never grant trust or suppress checks.

`analyzer.Prepare` derives source units and freezes documents. The engine
then applies host scopes and collects any requested environment facts.
`PreparedChecks.Bind` binds observations to those documents and computes
the operation budget for each check. The engine runs the checks and provides
the validated rule descriptors in execution order for the scanner identity.
The public `scout.Rules` catalog retains its separate discovery order.

`internal/dev/hookscenario` interprets pinned fixture scripts under finite command
models. `internal/analysis/harness` discovers plugins and publishes the component
graph. `internal/analysis/hooktrace` follows command hooks through captured files
under the shared analysis budget.

`internal/envcompare` compares saved environments and owns the checkpoint format
that binds captured bytes to an inspection. `internal/syntax/jsonconfig` checks
the structure of saved JSON before typed decoding. The CLI selects inputs,
replays discovery, manages checkpoint files and publishes reports.

`environment/surface.go` owns the passive fact inputs for joint environment
analysis. `bundle/surface.go` implements their collection from prepared documents.
The environment evaluator remains independent of collectors and syntax backends.

`internal/promptguard` owns the narrow raw-byte prohibition shared by literal and
native signature checks. It depends only on the standard library; signature
backends do not depend on `internal/analysis`.

Keep unit tests and fixtures beside their package. Use `foo_test.go` for tests of
`foo.go`; separate files when build constraints or a substantial component justify it.
End-to-end Scanner tests live in `tests/`; shared support belongs to `internal/scantest`.
CLI tests stay with the command adapter. Host adapter tests stay with integration assets.

Move embedded assets with their owning package. Preserve license and provenance
references when moving or renaming code. Do not rewrite recorded evidence.

## Documentation and working data

Guides live under `docs/user`, `docs/reference` and `docs/development`. Use the [writing conventions](documentation.md) for English, Russian and GoDoc.

`bin/` holds builds and `.work/` holds temporary reports and metrics. See [build paths](native-build.md#installation-and-output-paths) for overrides and cleanup. Acceptance captures and provenance receipts live under `testdata/`.
