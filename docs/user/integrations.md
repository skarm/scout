# Integrations and MCP

English · [Русский](integrations.ru.md)

## Before opening a worktree

Follow the [repository guide](repository.md) from a trusted directory. Use [the review script](../../examples/scout-repository-review.sh) on every prepared base and PR head pair. Supply `BASE_TREE`, `HEAD_TREE`, an absolute `SCOUT_BIN` and an absolute `SCOUT_CONFIG` from the runner. Set `PR_HEAD` to `owner/project@FULL_SHA` for GitHub or `https://gitlab.example.invalid/group/project@FULL_SHA` with `PR_PLATFORM=gitlab`. Use the actual 40-character lowercase head SHA. The head here is the proposed commit before merging. Record the base commit in the job. A missing base cannot produce a comparison.

For a signed policy, set `SCOUT_PROJECT_ID`, `SCOUT_PACK_STORE`, `SCOUT_PACK_KEY`, `SCOUT_PACK_PUBLISHER` and `SCOUT_PACK_SHA256` outside the candidate. Keep inputs read-only and use minimal permissions. Keep the private store, reports and state out of public artifacts. Configure the [launcher](../../examples/repo-open/main.go) with the matching trusted paths, project, version, publisher, payload digest and policy booleans. Configure `stateFile` and `stateDigest` together to recheck a local approval. A policy mismatch keeps the editor closed. Each folder gets a separate check.

## Reviewer bundles

```sh
scout integrations list
scout integrations export --bundle agent-skill --output /tmp/scout-reviewer.zip
scout integrations export --bundle opencode --output /tmp/scout-opencode.zip
```

Available layouts are `agent-skill`, `claude-code`, `codex`, `pi`, `opencode` and
`review-materials`. Exports create new ZIP files with English/Russian instructions,
licenses and a file manifest. They do not install the bundle.
See [bundle setup](../../internal/distribution/integrations/assets/README.md).

## Pi and OpenCode

The operator supplies an absolute `SCOUT_BIN` and named targets in `SCOUT_TARGETS`.
The model chooses only a target alias and optional `semantic` flag. Pi requests
interactive confirmation; OpenCode uses `context.ask`.

Pi and OpenCode run Scout with an empty `PATH`. Register an absolute local path,
an HTTPS archive, or a GitHub repository with a full 40-character commit
`revision` for archive download. The adapters reject targets requiring external Git.

The default profile is standard. Semantic review requires a configured `SCOUT_REVIEWER`
and separate upload permission. `SCOUT_REDUCED_CORE=1` explicitly selects custom
checks without native backends. The tool preserves partial/blocked results and
returns a bounded summary. Use a separate CLI call when the full report is needed.

## MCP server

```sh
scout mcp --profile standard --transport stdio \
  --target candidate=/absolute/review/candidate
scout mcp --profile standard --transport http --listen 127.0.0.1:8837 \
  --token-env SCOUT_MCP_TOKEN --target candidate=/absolute/review/candidate
```

`scan_skill` accepts an authorized target key or an upload with a filename and
base64 content. Decoded upload content is limited to 128 KiB.
`compare_skills` uses two authorized target keys. Tool arguments cannot choose
arbitrary paths or change the configured profile, provider or approvals.
Without named targets, stdio supports uploads only.

### MCP stdio in agent clients

Use a trusted Scout binary and an absolute path to a local input you authorize
the agent to scan. Replace both example paths and merge only the `scout` entry
into the appropriate configuration. The client starts Scout as a local process.

**Codex.** Add this entry to `~/.codex/config.toml`. [Codex MCP configuration](https://developers.openai.com/codex/mcp)

```toml
[mcp_servers.scout]
command = "/absolute/path/to/scout"
args = ["mcp", "--profile", "standard", "--transport", "stdio", "--target", "candidate=/absolute/review/candidate"]
```

**Claude Code and Cursor.** Use `.mcp.json` at the project root for Claude Code.
Use `.cursor/mcp.json` for Cursor. Approve the `scout` server in the client when
prompted. [Claude Code MCP](https://code.claude.com/docs/en/mcp) · [Cursor MCP](https://cursor.com/docs/mcp)

```json
{
  "mcpServers": {
    "scout": {
      "command": "/absolute/path/to/scout",
      "args": ["mcp", "--profile", "standard", "--transport", "stdio", "--target", "candidate=/absolute/review/candidate"]
    }
  }
}
```

**GitHub Copilot CLI.** Use `.github/mcp.json` in a trusted Git repository. This
entry exposes `scan_skill`. A `scout` entry in `.mcp.json` in the same directory
takes precedence. [Copilot CLI MCP configuration](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers)

```json
{
  "mcpServers": {
    "scout": {
      "type": "local",
      "command": "/absolute/path/to/scout",
      "args": ["mcp", "--profile", "standard", "--transport", "stdio", "--target", "candidate=/absolute/review/candidate"],
      "tools": ["scan_skill"]
    }
  }
}
```

**OpenCode.** Use `opencode.json` at the project root. [OpenCode MCP configuration](https://opencode.ai/docs/mcp-servers/)

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "scout": {
      "type": "local",
      "command": ["/absolute/path/to/scout", "mcp", "--profile", "standard", "--transport", "stdio", "--target", "candidate=/absolute/review/candidate"],
      "enabled": true
    }
  }
}
```

Start a session and ask the agent to call Scout’s `scan_skill` with
`{"target":"candidate"}` and report the decision and run state. The client may
prefix the tool name with `scout`. In the result, look for a Scout report with
`operation` set to `scan`, `evaluation.decision`, and `run.state`. If Copilot
CLI saves a large tool result to a file, open the file it names to inspect the
report. In Cursor CLI, approve the `scout` entry with `agent mcp enable scout`
and confirm discovery with `agent mcp list-tools scout`. An authenticated
agent session can call the tool.
[Cursor CLI MCP](https://cursor.com/docs/cli/mcp)

### MCP responses and HTTP transport

Reports include the same JSON in `structuredContent` and in a text block when
both fit in the 8 MiB JSON-RPC response limit (excluding the trailing newline).
If only the structured report fits, the text block is a summary, not a partial
JSON document. If the structured report with the summary cannot fit, the server
returns a JSON-RPC error; no approval is inferred.

The CLI HTTP transport requires a numeric loopback bind and an explicit bearer secret of
32–512 bytes. Browser origins are denied unless allowed through `--origin`.
The server supports JSON responses, without SSE or GET streaming.
After initialization, include the returned `Mcp-Session-Id` on subsequent
requests. POST and DELETE without it return HTTP 400, except for the initial
POST. An expired or terminated session returns HTTP 404 on POST, GET or DELETE;
GET without an ID or with an active session ID returns HTTP 405 because SSE is
not available.

The server negotiates MCP `2025-06-18` over JSON-RPC 2.0. Request parameter names
are case-sensitive; request metadata belongs in an optional `_meta` object within `params`.
Numeric request IDs use the signed 64-bit range; decimal and exponent spellings
of integers are accepted and echoed unchanged. Message, depth and node limits
still apply. HTTP authentication scheme names are case-insensitive; bearer
secrets are compared exactly. Responses with status 401 include a
`WWW-Authenticate` header with the Bearer scheme.

Go's `mcp.New` borrows a Scanner and trusted `policy.Gate`.
See [API ownership](../development/go-api.md#coordinates-limits-and-trust).

## Verification

`make host-test` checks permissions, cancellation and exit-code handling using
SDK fixtures and the real CLI. Real-host compatibility requires separate testing.

## Admission in a package manager

Stage one immutable package in a private directory. Give the scanner and the
installer read access to that same staged object. Keep the pinned Scanner,
operator policy, approvals and report destination outside it. Run the required
gate from a trusted job that the candidate cannot modify.

```sh
status=0
scout scan --profile standard --format json --output "$hold/result.json" -- "$root" || status=$?
case "$status" in
  0) jq -e '.run.state == "complete" and .evaluation.decision == "allow" and
       (.run.targets[0].analysis.artifact.snapshot_sha256 | length) > 0' \
       "$hold/result.json" >/dev/null || exit 2 ;;
  1) exit 1 ;;
  *) exit 2 ;;
esac
```

Here `root` identifies the staged directory and `hold` is a new private report
directory. The example uses the default policy and requires jq. The JSON check
is a consistency check on fresh, trusted process output. For Go callers,
[prepare the report and use PreparedCode](../../examples/go-api/main.go).

Bind the result to the staged object, its reported identity scope, engine,
rulepack and policy. Promote only that immutable object after success. If the
installer would fetch again, resolve a mutable path, generate files or install
more dependencies, capture and check the new inputs first. A digest alone
cannot prevent replacement between checking and use. Retain the report for
Review, Block and incomplete outcomes whenever available.
