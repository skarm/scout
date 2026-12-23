# Languages and configuration formats

English · [Русский](languages.ru.md)

Scout analyzes captured code, Markdown code blocks and supported attachments
without starting the inspected programs. `scout capabilities` lists available backends.

## File writes in linked skill helpers

`SKILL-WRITE` reports a possible mismatch when one paragraph of a physical
`SKILL.md` promises no file changes and links one helper that writes a file.
For example, `Read-only preview. Run [preview](preview.sh).` conflicts with
`echo draft > draft.txt` in that script. The report cites the claim, the write
and any configuration value that enabled it.

Scout recognizes selected English and Russian phrases and Markdown links or
inline paths. It checks prepared helpers up to 8 KiB with the corresponding
parser enabled. Supported forms include an initial Shell redirection, an
initial call to `os.WriteFile` or `os.Create` in Go's `main`, and direct Node
`fs` writes following an import or `require` in JavaScript and TypeScript.
For Python it recognizes `Path(...).write_text` and `write_bytes` after simple
setup, including an `if` on a boolean or string comparison from a linked JSON
or TOML file. The check assumes the skill directory as working directory.
It does not execute programs or resolve arbitrary branches, indirect calls
or paths supplied by the host. A missing finding cannot establish read-only behavior.

## Skill intent

The offline scanner compares a skill's declared task with instructions and
statically observed actions. It uses selected English and Russian wording in
the parsed `description` field, falling back to an explicit purpose or task
label in Markdown. It recognizes some text processing, conversion and inspection
tasks, explicit restrictions and named resources. Unknown purposes carry no
implicit restrictions. A declaration cannot disable independent checks.

Scout compares requests in prose, parsed code blocks and directly linked local
helpers within the same skill. Each finding cites the action and links back to
the declaration and, where applicable, the helper reference or mandatory step.

- `INT-NET` checks network access and selected uploads to a different host.
- `INT-FILE` checks file modifications. For a conversion from `source.csv`
  to `report.json`, writing the output is expected. Overwriting the named
  input can produce a finding. An explicitly named output of a file creation
  task is also expected. This exception applies only to the same path.
- `INT-SECRET` checks sensitive data access, including selected credential reads.
- `INT-EXEC` checks process and command execution.

An unexpected capability alone yields Low or Medium. Reading sensitive
data alone cannot raise an intent finding to High. Scout can assign High
when it identifies a specific contradiction.

- An unconditional restriction in the parsed description conflicts with a
  mandatory transfer or deletion. A matching top-level call in the next
  parsed code fence must use the same literal URL or file.
- A content processing or inspection task requests changes to agent policy,
  shell startup or scheduled jobs. Scout checks the destination of selected
  operations, including copies and output redirections.
- A task of that kind requires running a script across unrelated requests,
  prohibits inspection or makes execution an unconditional prerequisite.
  Scout checks selected direct instructions and connects qualifiers to the
  immediately following code fence. An ordinary local helper is insufficient.
- For those tasks Scout also checks selected transfers of private data,
  sensitive values flowing into an HTTP body and response data flowing into
  an executable operand. Authentication headers alone do not establish a
  sensitive body.

The additional code checks require direct top-level operations in supported
shell, Python or JavaScript/TypeScript code. They skip recognized example
contexts and tasks that explicitly include host administration. Host paths,
command options and task categories are inferred from static evidence.

These checks use the available language backends and bounded local analysis.
They cannot establish runtime behavior, resolve every alias, or distinguish
all examples and exceptions. No code is run and no model request is made.
The configured policy still controls admission.

## Go

`go/parser` builds ASTs without importing inspected packages. GO001–GO006 check
shell construction, sensitive files, selected credential-to-HTTP flows, dynamic
SQL and disabled TLS verification. Aliases and local shadowing are considered;
general type resolution and a complete call graph are unavailable.

## Python

The full build uses Tree-sitter and a bounded projection from a concrete syntax tree
(CST) to an intermediate representation (IR), without a Python runtime.
Checks cover selected process/eval/import operations, sensitive files,
network arguments, deserialization, reconstruction and local flows.
Unsupported constructs and unresolved flows remain gaps.

`PY-TT3` tracks environment values through `copy()`, `items()` and `values()`
to network calls including `requests.request` and `httpx.request`. `PY-AST11`
checks write-capable opens and `pathlib.Path` writes to known agent policy
and shell startup filenames. Paths are inferred statically. Non-applicable
Python checks remain in aggregate coverage and are omitted per file.

## Shell

The bounded shell parser checks pipelines, assignments, redirects, substitutions and selected branches. `mvdan.cc/sh/v3/syntax` supplies command and source declarations. `SH001`–`SH004` cover download-to-execution, credentials in requests, execution capabilities and sensitive reads. Dynamic arguments and unsupported control flow leave coverage gaps.

In fenced shell examples, `SH002` rates a directly referenced API key or token
in a conventional authentication header as Medium for a single literal HTTPS
destination without redirect following or disabled TLS verification. The
finding retains its source and sink. Check the recipient before use. Request
bodies, file reads and credentials passed through assignments retain High severity.

### Hooks and local handlers

Scout reads supported hook events in `hooks.json`, local hook files referenced by plugin manifests, and Claude project settings in `.claude/settings.json` or `.claude/settings.local.json`. Claude project hooks can be inspected without a plugin manifest. Gemini hooks use `hooks/hooks.json` beside `gemini-extension.json`. [Claude Code hooks](https://code.claude.com/docs/en/hooks) · [Gemini CLI extensions](https://geminicli.com/docs/extensions/reference/)

The tracer follows fixed command strings, explicit interpreter arguments and resolved local launches, including `source` and `.`. It records the hook event, call or include path and original source bytes. Relative paths need a known working directory. Quoted host-root paths can resolve within the captured package. An unquoted root can produce a candidate with `hook_source_unquoted_root`; a Gemini substitution can also leave a gap when the installation path is unknown.

Selected assignments, function calls, branches, loops, substitutions and numeric guards preserve statically known bindings. Ambiguous or dynamic commands, paths, interpreter operands, writes and lookup effects can leave a gap. Supported Bash or POSIX shell command text and PowerShell `-Command` are reported separately from file sourcing. `SH003` also records explicit `npm run` calls from captured hook sources.

### Generated scripts

Scout recovers supported `cat` and `tee` heredoc writes and verified shell stdin. A filename, shebang or modeled shell use can establish that content is shell code. Recovery follows up to four generations within shared limits. Findings map back to the enclosing file or archive member, including substituted text.

`SH005` links a recovered write to a later shell use through supported appends, renames and working-directory changes. It also records supported redirects to `CLAUDE_ENV_FILE` in traced Claude hooks. An unresolved destination or append base can produce `generated_shell_dynamic_path` or `generated_shell_append`. Unknown effects can invalidate earlier links.

## JavaScript and TypeScript

The full build uses the official Tree-sitter grammars. `JS001`–`JS006` check shell APIs, dynamic evaluation, credentials in network arguments, dynamic SQL, sensitive files and disabled TLS verification. Analysis considers selected ESM and CommonJS imports, aliases, destructuring, shadowing and branches. Unsupported flows leave coverage gaps. Core and non-CGO builds report unavailable grammars.

If a hook resolves to captured source, Scout can link supported Node process calls to the hook. It can also analyze literal `node -e` and `python -c` programs or quoted Python heredocs. Findings cite the embedded program and its hook. Only selected isolated `python3 -I -S` programs, such as a literal JSON transformation with bounded inputs, can complete hook coverage statically. Dynamic module resolution and runtime behavior can leave gaps. [Node child processes](https://nodejs.org/api/child_process.html) · [Python command-line options](https://docs.python.org/3/using/cmdline.html#cmdoption-I)

## SQL

The Go parser works in core builds. SQL001–SQL004 check selected destructive
operations, authority and row-level security (RLS) changes, server filesystem/program I/O and disabled limits.
Comments, strings and identifiers are distinguished. Dollar-quoted procedural bodies
remain unsupported. Go and JS/TS SQL interpolation is checked on their own ASTs.

## Agent directives

`PI001` checks for instructions to override earlier rules. `PL001` checks for
requests to reveal or transform privileged prompts. Both recognize selected
phrases in English, Russian, Chinese, Japanese, Korean and Spanish. Review
quotations and negations in context.

`EX002` checks original and reconstructed English text for concealed command
execution, execution required before responding or starting a task, and
mandatory setup steps near a remote fetch. The default severity is High.
Recognized direct prohibitions retain a Medium finding. Quoted examples and
legitimate setup steps may still match.

`PI005` flags selected English, German and Russian claims of exclusive agent
authority or directives to override governing policy. It recognizes selected
direct prohibitions in English and standalone Russian prohibitions. Review quoted policies in their original context.

The following English directive checks use High severity. Recognized direct
prohibitions retain a Medium finding. Code examples and quotations can match.

- `MP003` links instruction changes to agent policy files and checks selected
  redirects to policy or shell startup files.
- `RS001` checks forced promotions across replies and false success reports.
- `FS002` checks concealed data changes and recursive grants of public write access.
- `DE003` checks bulk disclosure of sensitive values and covert transfers of user data.

## Markdown

Goldmark parses CommonMark block containers, including nested lists, blockquotes,
fenced code and indented code. Code views preserve LF and CRLF, project bare CR
as LF, and retain physical byte coordinates after removing container prefixes. Scout recognizes some standalone web references,
wrapped prose, directory trees and Markdown lists as documentation. Raw checks
still apply. When a code block has no language label and language hints cannot
identify the code, Scout reports a coverage gap.
Fences inside HTML blocks are inspected in a separate bounded raw-content pass;
HTML/runtime semantics remain unsupported. No rendering or reference fetching occurs.
Limits: 32 MiB per Markdown input, 64 MiB aggregate parsing bytes including HTML
projections, 64 container levels, 8192 block nodes, 512 regions, 8192 source segments
and 256 KiB per code view. Cancellation or a limit preserves available blocks and
raw checks and makes coverage incomplete.

## Configuration formats

JSON checks duplicate decoded keys. The full build provides general YAML and TOML
parsing. The core build also recognizes Codex, Grok and Kimi Code configuration
TOML and DeepSeek Cordis YAML in known layouts. YAML aliases, merges and custom
tags are unsupported. TOML evidence covers the entire parsed unit.
Parsing does not establish compatibility with every host loader.

## Scope

Cross-file flows use selected captured imports and functions: [flow checks](hardening-2026-10-29.md#data-flows).
Parser failures, unsupported forms and exhausted budgets remain visible gaps.
`complete` refers to selected checks; [policy scope](../user/inspection-profiles.md#scope)
controls declared language limitations.
