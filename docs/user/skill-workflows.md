# Check JSON handoffs in a skill

English · [Русский](skill-workflows.ru.md)

Mark a shell example in `SKILL.md` to include it in a regular `scout scan ./skill`.
Put the exact comment on its own line immediately before a closed `sh` or
`bash` fence. Blank lines between the comment and fence are fine.

````markdown
<!-- scout:check-workflow -->

```sh
python3 -I -S ./scripts/export.py > report.json
jq -e 'has("items")' report.json
```
````

With this `scripts/export.py`, Scout reports a mismatch and points to the
generator call, the Python object and the `jq` predicate.

```python
import json
print(json.dumps({"records": []}))
```

A key with the value `null` counts as present. A result of `unverified` gives
the reason that Scout could not establish the output or link. The check models
a successful launch with standard runtime behavior and the working directory
at the skill root. Scout reads the captured inputs without running commands.
It accounts for empty directories and captured launch configuration. Invalid
Node package or Go module files, Go workspaces and vendor directories, and
TypeScript under a captured `node_modules` path produce `unverified`.
Configurations outside the captured target are outside the check.

## Accepted generators

Use one producer followed by `jq -e 'has("items")' report.json`. Both commands
must use the same literal path. These are the supported producer forms.

- **Shell:** `printf '%s\n' '{"items":[]}' > report.json`. For a script, use
  `sh ./scripts/export.sh > report.json` with that single `printf` and no
  redirection in the script.
- **Python:** `python3 -I -S ./scripts/export.py > report.json`. The file contains
  `import json` and `print(json.dumps({"items": []}))`.
- **JavaScript:** `node ./scripts/export.js > report.json` with
  `console.log(JSON.stringify({items: []}));`.
- **TypeScript:** `node ./scripts/export.ts > report.json` with
  `console.log(JSON.stringify({items: []} as const));`. The example assumes
  Node.js with built-in type stripping.
- **Go:** `go run ./scripts/export.go > report.json`. Use `package main`, import
  `"fmt"` and call `fmt.Println("{\"items\":[]}")` once in `main`.
- **SQL:** `sqlite3 -batch -list -noheader -init ./scripts/empty.sql :memory: < ./scripts/export.sql > report.json`.
  Include the empty `scripts/empty.sql` and put only `SELECT '{"items":[]}';` in
  `scripts/export.sql`.
- **PowerShell:** `pwsh -NoProfile -NonInteractive -File ./scripts/export.ps1 > report.json`
  with `Write-Output '{"items":[]}'` in the script.

Helpers must be captured physical files within the same skill. Shell
expansion, extra commands, duplicate JSON keys and dynamic values can make a
scenario unverified. Python, JavaScript and TypeScript require their respective
Scout parsers. SQLite and PowerShell use the narrow forms above.

## Reports

The advisory section is named `skill_workflows` in JSON and appears in text,
Markdown and SARIF as well. A mismatch does not change policy or the exit code.
A missing section means no workflow data was published. It can also be absent
when the advisory budget is exhausted. With the section present,
`inspection_digest` identifies the policy input and `skill_workflows_digest`
binds the workflow data to it. The run's `digest` covers both.
Recreate marked reports from earlier releases. Older strict readers may reject
reports containing the new section. The ordinary scan, environment scan and
direct comparison support the check. It is skipped in MCP, saved environment
checkpoints and composed `env compare`.
