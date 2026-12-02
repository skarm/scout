# Check JSON handoffs in a skill

English · [Русский](skill-workflows.ru.md)

During a regular `scout scan ./skill`, Scout automatically checks shell
examples in `SKILL.md` that pass a JSON object to a key check through a local
file or stdout. It reads the captured sources without executing commands.

````markdown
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
the reason Scout could not establish the output, key check, or link. The check models
a successful launch with standard runtime behavior and the working directory
at the skill root. Scout reads the captured inputs without running commands.
It accounts for empty directories and captured launch configuration. Invalid
Node package or Go module files, Go workspaces and vendor directories, and
TypeScript under a captured `node_modules` path produce `unverified`.
Configurations outside the captured target are outside the check.

## Accepted generators

The producer writes JSON to stdout. The shell can redirect it to a local
`.json` file or pass it directly to the consumer with `|`.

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

## Accepted consumers

- **jq** — `jq -e 'has("items")' report.json`. The long flag `--exit-status`,
  input redirection and a direct pipe also work.
- **Python** — a literal key in `assert "items" in data` or `data["items"]`
  after `json.load`. Supported inputs are a literal filename, `sys.argv[1]`,
  and `sys.stdin`. The code can be inline with `-c` or in a captured `.py`
  file. Use `-I` to isolate the check from local Python modules.
- **Node.js** — `Object.hasOwn(data, "items")` with a strict assertion or a
  failed check that calls `process.exit(1)`. The data comes from `JSON.parse`
  and `readFileSync`, using a literal filename, a command-line argument, or
  stdin (file descriptor `0`). Supported forms include `node -e`, CommonJS
  `.cjs` scripts, and `.js` scripts with a verified CommonJS context.

```sh
printf '%s\n' '{"items":null}' | python3 -I -c 'import json, sys; assert "items" in json.load(sys.stdin)'
```

```sh
printf '%s\n' '{"items":null}' > report.json
node --input-type=commonjs -e 'const fs = require("node:fs"); const data = JSON.parse(fs.readFileSync(process.argv[1], "utf8")); if (!Object.hasOwn(data, "items")) process.exit(1)' report.json
```

Both sides of a file handoff must resolve to the same captured-root path.
Recognized checks with computed keys, unsupported code or ambiguous runtime
settings are reported as `unverified`. Python and Node.js consumers require
their respective Scout parsers. Reports include the consumer tool and, for
a proven script, the source location of its key check.

## Reports

The advisory section is named `skill_workflows` in JSON and YAML and appears
in text, Markdown and SARIF as well. A mismatch does not change policy or the
exit code.
A missing section means no workflow data was published. It can also be absent
when the advisory budget is exhausted. With the section present,
`inspection_digest` identifies the policy input and `skill_workflows_digest`
binds the workflow data to it. The run's `digest` covers both.
Older strict readers may reject reports containing the new section.
The ordinary scan, environment scan and
direct comparison support the check. It is skipped in MCP, saved environment
checkpoints and composed `env compare`.
