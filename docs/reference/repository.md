# Repository wire formats

English · [Русский](repository.ru.md)

[Operation guide](../user/repository.md)

The [Go report model](../../report/repository.go) defines the optional `scout.repository/v1` section in `scout.report/v1`. Paths use forward slashes and are relative to one target. Source ranges are zero-based, half-open byte intervals. Unless prefixed by `sha256:`, SHA-256 values are lowercase hexadecimal strings.

- `run.plan.repository` and each `analysis.inspection.repository` carry the selected scope, base assumption, boundary, optional operator project and pack identity. Check the target's allocated limits for comparisons.
- `analysis.repository` contains a digest of enumerated regular file paths, counts, enumeration status, integrity-only results, match records and entries. `entries[].id` joins to `analysis.components.components[].id`. Each declaration has a stable key and separate fingerprint. The adapter `static-worktree/1` fingerprints individual tasks, steps, jobs, events, servers, hook handlers with their group conditions and permission sets from canonical structured values. Other structured entries can share a configuration fingerprint. Repeated entries use occurrence order. Changes to an invoked task propagate along recorded calls. Markdown uses original bytes. Only Codex applies the sibling `AGENTS.override.md` override. Explicit imports by other clients remain active. VS Code tasks inherit `options.cwd` from the task file unless a more specific working directory is declared.
- `analysis.components.edges` identify origin, target, role, source, basis and confidence. Optional `resolution_base` distinguishes local calls resolved from different working directories. Confidence labels qualify the static association. No probability of execution is estimated. `references` includes unresolved requirements. `analysis.validation` records inventory, interpretation, resolution and correlation obligations.
- `run.comparison.repository` compares two fresh trees. `analysis.repository.previous` and `changes` compare one new observation to a historical operator record. For repository comparisons, `run.comparison.algorithm_version` matches `run.comparison.repository.version`. The `repository-delta/v2` format separates file changes from added, removed, changed and dependency-affected declarations. A shared implementation appears once in `files`. Each affected entry lists its first changed dependency. Text displays up to 64 entries per list. Inspect structured output for the full retained result.

With one known workspace, `.`, `./`, `${workspaceFolder}/` and `${workspaceFolder}/.` resolve to the same directory. Only cycle participants receive `task_cycle` or `dependency_cycle`. The gap `candidate_data_not_captured` means a possible data file named in a command argument is absent from the capture.

In v2, `--max-changes` counts a root file once, including its projection in `repository.files`. Derived objects and declaration changes consume their own slots. Readers still accept v1. A pack requiring conservative analysis rejects selected scope and activation-only changes in both live comparisons and trials.

## Local review and history

[Record fields and decoder](../../internal/repostate/state.go) define `scout.repository-state/v1`. The 16 MiB record carries project, scope, adapter, engine, plan and policy digests, snapshot, file metadata, declarations, dependencies, completion, original decision, reasons, approval flag and digest. The digest hashes Go JSON of the typed record with `digest` empty. Approval changes this digest. A local checksum is not a signature. Use private storage. Repeated declarations use occurrence-specific keys. The decoder rejects duplicate keys. Ambiguous changes can produce paired removals and additions. A content digest never authorizes other projects or policies. For transfer, externally sign an in-toto statement binding subject `scout.repository-state/v1/PROJECT` to the SHA-256 of the entire approved file, including its final newline if present. Verify the detached DSSE with a separately provisioned PEM key. Keep the two signature options in the trusted invocation on every recheck. The local checksum alone cannot authenticate a writer.

[Receipt fields](../../internal/commands/cli/repository_state.go) define `scout.repository-receipt/v1`. State records and receipts require `adapter` to equal `static-worktree/1`. Each JSON receipt has a random ID, UTC finish time, project, contract, policy, rules, snapshot, optional previous approval digest, state, decision and reasons. Records are operational history only. History is opt-in. Receipts are ordered by the parsed completion time and then ID. Invalid timestamps, non-matching filenames, unknown fields and incomplete allow decisions invalidate the listing. The directory must exist. Delete unwanted receipts explicitly.

A history directory holds up to 1024 `*.receipt.json` entries across projects. Other files do not count. Use a new directory when full. Concurrent writers wait up to two seconds for `.scout-history.lock`. After a crash, check that no writer is active before removing a stale lock directory.

## Organization package

[Package types and verifier](../../internal/distribution/repopack/pack.go) define a 2 MiB JSON wrapper. `payload` is base64 of the exact JSON payload bytes. `envelope` is a DSSE in-toto envelope binding the payload SHA-256 to subject `scout.repository-pack/v1/PUBLISHER/VERSION`. Explicitly pin the external public key, publisher, positive integer version and payload hash. [Signing fixture](../../internal/commands/cli/repository_pack_test.go) uses an inert test key. Never reuse that key.

Example payload before signing, with synthetic dates in Unix seconds

```json
{
  "schema": "scout.repository-pack/v1",
  "publisher": "team",
  "version": 3,
  "published": 1796083200,
  "expires": 1798761600,
  "revoked": false,
  "require_full": true,
  "require_standard": true,
  "require_conservative": true,
  "review_below_threshold": true,
  "max_capture_bytes": 33554432,
  "block_matches": true,
  "indicators": []
}
```

An indicator has `id`, `kind`, `value`, `source`, `published`, `expires`, `revoked`, `confidence` (low, medium or high) and an optional `campaign`. Up to 4096 indicators are supported. `sha256` matches an inventoried file hash. `domain` matches an exact lowercase ASCII hostname in supported structured server URL declarations, normalized without a trailing dot. No DNS or suffix matching. Duplicate IDs or values, revoked records, unknown fields, future publication and expiry before the package expires invalidate the set. Matches request review unless `block_matches` is set. Campaign labels do not modify structural analysis.

Local options start with the operator config and explicit flags. Mandatory signed requirements reject conflicts or strengthen the resulting review policy. Use a pinned file or a protected store. The optional signed fields `required_checks` (up to 128 check IDs), `allowed_sources` (up to 256 exact indicator sources) and `max_age_seconds` (positive seconds since publication, zero disables the extra deadline) constrain consumption. The earlier deadline applies. `exceptions` contains up to 512 records with `id`, `project`, `rule` (indicator ID), `path`, `scope`, `snapshot` (selected snapshot SHA-256), `reason` and `expires`. Two exceptions for the same project, scope, rule, path and snapshot are ambiguous and invalidate the package. Only a complete matching observation before expiry can suppress the indicator decision. The match stays visible. Other findings, new actions, missing coverage and dependency changes still matter.

The [operator store](../../internal/commands/cli/repository_store.go) is a `scout.repository-pack-store/v1` file. Unknown fields invalidate the store. It contains current and previous signed files, a highest version and up to 4096 audit events in 8 MiB. The store is local mutable state. Protect it against replacement and keep independent backups. Rotation binds the exact PEM bytes. Each use verifies the package again. Downloads require explicit HTTPS host, content pin, 2 MiB limit and 15 second timeout. The [trial output](../../internal/commands/cli/repository_pack.go) uses `scout.repository-trial/v1` with `recorded_evaluation` and `trial_evaluation`. Trial decisions on stored evidence do not refresh approval. With no trusted key or with an expired package, `scout pack inspect` and `scout pack import` fail. A configured scan also fails. Package validation does not start a service.
