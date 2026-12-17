# Check a worktree before opening it

English · [Русский](repository.ru.md)

Run a trusted Scout binary **outside the project**. Each invocation reads current files once within its budgets and exits. No Git command, project hook, editor, server, background job or network service is needed. A declaration gives no evidence that a command ran. Two identical observations cannot reveal an intervening edit.

`-R` selects a local repository. `-RA` means `--repo --files activation`. Put flags before paths. See [options and budgets](../reference/cli.md#unified).

```sh
scout scan -R --format markdown ./project
scout scan -RA --coverage conservative --format json ./project
scout scan -RA --max-entries 12000 ./large
scout compare -R --format markdown ./base ./candidate
scout compare -R --changes activation --format json ./base ./candidate
```

The default `--files all` (reported as `full`) includes hidden, ignored and uncommitted files. It excludes Git storage named `.git` throughout the tree. Empty full scans, unreadable files, refused links, unavailable required parsers and exhausted budgets prevent admission. `activation` enumerates names and inspects recognized entries and their selected local dependencies. Other regular files contribute to the index and outside count. A successful empty selection covers enumeration only. There is no fallback between scopes. Enumeration and selected-file limits apply both per tree (`--per-target-entries`, `--per-target-files`) and across the run (`--max-entries`, `--max-files`). Comparisons divide the aggregate budgets equally. Oversize objects can have an integrity-only SHA-256 within a separate 64 MiB per-tree read allowance. One byte of headroom is required to detect growth. A single file of exactly 64 MiB exhausts the allowance before hashing. An integrity result never satisfies content checks.

`--coverage conservative` also requests review for declared language limitations. `--coverage selected` accepts those limits when the selected work completes. Both preserve execution gaps. Exit **0** means complete and allowed, **1** means complete with review or block, **2** means incomplete, invalid input or output failure. Keep the report even on 2. First-run automatic actions, explicit model requests and permissions need review. A fresh comparison reviews all content changes by default. `--changes activation` limits that change requirement to the repository delta. Independent findings and coverage still apply. The original `compare` retains its policy.

A default single scan allows 24000 entries, 12000 files, 32 MiB for one file and 32 MiB in total. The capture ceilings are 100000 entries, no more files than entries, 32 MiB per file and 256 MiB in total. Other parser, directory, graph and output limits still apply. Inspect `run.plan.limits` and target limits. Increasing an enumeration budget alone cannot make an oversized full scan complete. Separate scans cannot establish a single complete result. YARA-X uses the configured per-target file budget, including extracted objects. In the standard profile, any incomplete mandatory signature check still yields exit code 2. The default budgets accommodate 10000 small files in 32 directories. Repository JSON omits indentation and retains all fields and per-file outcomes. A two-tree comparison gets 6000 files per side. When the inspection plan changes, review a fresh candidate before approving it.

```sh
scout scan -R --format json ./project
```

## Approve a local record

Use a private operator directory outside both trees and create its `history` directory first. Here the operator explicitly accepts selected language scope throughout. Choose the same flags for review, approval and recheck.

```sh
scout scan -R --coverage selected --project-id demo --save-candidate "$STATE_DIR/candidate.json" ./project
scout state inspect "$STATE_DIR/candidate.json"
```

Choose a fresh filename for each candidate. Existing files are never replaced by `--save-candidate`. Review the candidate and the full scan report. Copy the candidate's `digest` into `REVIEWED_DIGEST` only after review. Independent review reasons, blocks or gaps prevent approval.

```sh
scout state approve --project-id demo --coverage selected \
  --candidate "$STATE_DIR/candidate.json" --expected-digest "$REVIEWED_DIGEST" \
  --output "$STATE_DIR/approved.json" ./project
scout scan -R --project-id demo --coverage selected --state "$STATE_DIR/approved.json" \
  --history-dir "$STATE_DIR/history" ./project
scout state history --project-id demo --history-dir "$STATE_DIR/history"
```

Approval rescans before atomic publication. To replace an existing approved record, pass `--previous-digest` with the current approved record's digest under the same project ID. Keep old versions separately. For rollback, select the previous trusted record with its matching binary, options and policy, then scan again. Changed contracts require a fresh candidate. A checksum detects corruption. Protect the directory from writers and never accept a candidate project’s own state. Records are local and unsigned by default. To verify an externally signed copy on another machine, supply `--state-key PUBLIC.pem --state-envelope APPROVED.dsse` alongside `--state`. Both options are required together. Pin the key independently. History lists past runs only, bounded to 1024 directory entries. Paths and digests can be sensitive.


## Scope of repository/v1

The adapter reads potential directory scopes, selected AGENTS/CLAUDE/GEMINI and skill documents, Cursor and Copilot rules, simple imperative lines, standalone Claude/Gemini imports, selected command hooks, permission and server settings. It follows literal POSIX paths relative to the declaring project or explicit static working directory. Examples in fences do not create execution links. Syntax checks of those fences remain independent. It supports a subset of JSONC tasks, static task dependencies, debug task references, single-folder workspaces and named workspace folders selected by a literal `options.cwd`, container lifecycle values and build pointers. Workflow jobs and local action metadata use the YAML backend. A local action can link to its entry file. External revisions are declarations only.

The `static-worktree/5` adapter also recognizes selected Kimi, ZCode, Grok, OpenClaw, Qwen and DeepSeek settings and manifests. It follows literal shell sources, interpreter operands and some JavaScript imports. Worktree boundaries stop local references. The limits include 128 dependency transitions for script and document expansion, 4096 declarations and file nodes combined, and 4096 references. For Actions, `run` in a composite uses the workspace, while `github.action_path` and implementation metadata use the action directory. A bare external ref can be a tag or branch. Only explicit refs distinguish the two. Conditions cover simple status checks, selected equality tests and conjunctions. No matrix expansion or client execution occurs.

The adapter does not model every client, loader precedence, multi-folder substitution, plugin manifest, dynamic command, composite action or arbitrary script import. Some inputs produce explicit gaps. Unrecognized layouts can be outside activation coverage. Use native builds for YAML and JavaScript. `--profile custom --checks none` is a reduced core example and retains mandatory parser gaps. The repository graph is separate from the legacy runtime interpretation contract. Use ordinary scans for existing plugin loader checks.

Reference links for the implemented subset, 2026-12-17. No installed client was exercised. [Codex](https://developers.openai.com/codex/guides/agents-md/), [Claude Code](https://code.claude.com/docs/en/hooks), [Cursor](https://cursor.com/docs/context/rules), [Copilot](https://docs.github.com/en/copilot/how-tos/configure-custom-instructions/add-repository-instructions), [Gemini](https://geminicli.com/docs/cli/gemini-md/), [VS Code](https://code.visualstudio.com/docs/debugtest/tasks), [Dev Containers](https://containers.dev/implementors/json_reference/), [Actions](https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax).

Workspace-level `launch.configurations` can reference tasks from the `tasks` section of the same `.code-workspace` file. A missing or ambiguous label prevents admission. The adapter version changed with this coverage. Approvals from adapters v2 and v3 remain inspectable. Rescan and approve a new candidate before admission. An incompatible approval yields an incomplete report and exit code 2.

The adapter accounts for explicit MCP working directories, selected Copilot settings and `applyTo`, Codex `notify`, OpenCode scripts and local plugin entries. A TOML declaration without precise source evidence still leaves coverage incomplete. Workflow changes include global permissions, environment and defaults. For a trial of a comparison with `--changes activation`, pass this flag explicitly to `scout pack trial`.

## Offline packages

```sh
scout pack inspect "$PACK" --pack-key "$KEY" --pack-publisher team \
  --pack-version 3 --pack-sha256 "$PAYLOAD_SHA256"
scout pack import --output "$STATE_DIR/team-3.json" --pack "$PACK" \
  --pack-key "$KEY" --pack-publisher team --pack-version 3 --pack-sha256 "$PAYLOAD_SHA256"
```

Supply the same five package options for scanning, comparison and approval, or select the same [named policy](../reference/cli.md#unified) with `-c /trusted/operator.json --policy team`. Import writes a new file and refuses replacement. Missing keys, wrong pins, invalid DSSE, expired or revoked content and conflicting mandatory constraints fail closed. Keep earlier versions and pins outside the project. Alternatively, keep a private store file outside the project. Test the policy against a complete sealed scan without an approval, review any new decisions, then activate it. Trial exit 0 only means the comparison ran. Inspect `trial_evaluation`. Start with review before enabling `block_matches`.

```sh
scout pack trial --report "$SAVED" --pack "$PACK" --pack-key "$KEY" \
  --pack-publisher team --pack-version 3 --pack-sha256 "$PAYLOAD_SHA256"
scout pack activate --pack-store "$STORE" --pack "$PACK" --pack-key "$KEY" \
  --pack-publisher team --pack-version 3 --pack-sha256 "$PAYLOAD_SHA256"
scout pack audit --pack-store "$STORE" --pack-key "$KEY" --pack-publisher team
scout scan -R --pack-store "$STORE" --pack-key "$KEY" --pack-publisher team \
  --pack-sha256 "$PAYLOAD_SHA256" ./project
```

For replacement, add `--previous-sha256 CURRENT` and use a version above every previously activated version. A key change also requires `--rotate-from-key-sha256 OLD_PEM_SHA256`. For rollback, replace `activate` with `rollback`, omit `--pack`, supply the current hash via `--previous-sha256` and pin the still-valid previous version, hash and key. The highest version remains recorded. The operator protects store backups and distributes keys. For a single HTTPS update, use `update` instead of `activate` and replace `--pack FILE` with `--allow-network --origin packages.example.invalid --source https://packages.example.invalid/team.json --download-sha256 SIGNED_FILE_SHA256`. The wrapper and payload hashes differ. Scanning never runs this command. See the [wire format](../reference/repository.md).

### Update and rollback

This example updates a store from version 3 to 4, then restores version 3. Both versions use the same signing key. Supply trusted digests for both versions. `FILE4` is the SHA-256 of the signed file. `HASH3` and `HASH4` are the payload digests. Network permission applies only to the update.

```sh
scout pack update --pack-store "$STORE" --pack-key "$KEY" --pack-publisher team \
  --previous-sha256 "$HASH3" --pack-version 4 --pack-sha256 "$HASH4" \
  --allow-network --origin "$HOST" --source "https://$HOST/team.json" --download-sha256 "$FILE4"
scout pack rollback --pack-store "$STORE" --pack-key "$KEY" --pack-publisher team \
  --previous-sha256 "$HASH4" --pack-version 3 --pack-sha256 "$HASH3"
```

### Invalid invocations

Each line below returns exit code 2. Only comparisons accept `--changes` among the two inspection commands. Comparisons need two trees. Inspection needs one record, approval needs a reviewed candidate and digest, and history needs a directory and project ID. The package examples omit required inputs or select options for a different operation.

```text
scout scan -R --changes activation ./project
scout compare -R ./base
scout state inspect
scout state approve --project-id demo ./project
scout state history --project-id demo
scout pack create --id team/checks
scout pack inspect --type rules
scout pack inspect
scout pack import
scout pack activate
scout pack update --source https://packages.example.invalid/team.json
scout pack rollback --pack-version 3
scout pack audit --previous-sha256 abc
scout pack trial --changes activation
```

## API and integrations

```go
func inspect(ctx context.Context, root string) (report.Run, error) {
    s, err := scout.New(ctx, scout.DefaultOptions())
    if err != nil { return report.Run{}, err }
    defer s.Close()
    target, err := scout.RepositoryPath(root, scout.RepositoryOptions{
        Scope: "full", ProjectID: "demo",
    })
    if err != nil { return report.Run{}, err }
    return s.Scan(ctx, target)
}
```

Use `github.com/skarm/scout` and its `report` package. Evaluate the sealed result through `policy.Gate` and `report.Prepare`. `ScanMany` accepts one repository. `Compare` requires two matching repository targets. State and pack management here are CLI features.

[CI script](../../examples/scout-repository-review.sh) takes two prepared read-only directories and a trusted PR head identity. Use a runner without application secrets, check every commit and avoid running candidate scripts, filters or submodules. Keep the operator config and binary outside both directories. [Manual VS Code task](../../examples/repo-task.json) belongs in user tasks. [Pre-open wrapper](../../examples/repo-open/main.go) uses fixed operator paths and standard conservative checks. Build from the trusted checkout with `go build -o /opt/trusted/bin/repo-open ./examples/repo-open` after setting the executable paths. It opens only after a fresh validated 0. Directory identity checks cannot detect every concurrent edit. Use immutable trees for a strict handoff. No Workspace Trust or MCP settings change.

The launcher consumes stdout from the current Scout process. It collapses repeated whitespace outside strings while reading. The trusted build has a `reportBudget` of 256 MiB for retained JSON. The decoder and validated document also consume memory. Unknown fields, duplicate names, trailing data, timeout, report budget exhaustion and failed diagnostics prevent opening. A file saved by an earlier call is never an input to the launcher. `scout pack trial` accepts saved reports up to 256 MiB. The existing `policy shadow` limit is unchanged. The launcher and `scout pack trial` accept up to 8 million JSON values at a maximum depth of 64. Other saved inputs retain the 4 million value limit.
