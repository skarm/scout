//nolint:testpackage // Uses the in-package scan fixture and options.
package scout

import (
	"strings"
	"testing"

	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/report"
)

func TestSkillWorkflowConsumers(t *testing.T) {
	opts := basicOptions()
	python, node := frontend.BackendFor("python").Available, scriptsyntax.Available()
	opts.Checks.Python = python
	s := testScanner(t, opts)

	const put = `printf '%s\n' '{"items":null}'`
	const file = put + " > report.json\n"
	const callNode = `node --input-type=commonjs -e '`
	const assertNode = `require("node:assert/strict")(Object.hasOwn(JSON.parse(require("node:fs").readFileSync(`
	for _, tc := range []struct {
		name, tool, example, helper, body string
		status                            report.SkillWorkflowStatus
		reason                            report.SkillWorkflowReason
	}{
		{name: "jq redirected", tool: "jq", example: file + `jq --exit-status 'has( "items" )' < report.json`, status: report.WorkflowMatch},
		{name: "jq condition", tool: "jq", example: put + ` > report.json && jq -e 'has("items")' report.json`, status: report.WorkflowMatch},
		{name: "jq pipe", tool: "jq", example: put + ` | jq -e 'has("missing")'`, status: report.WorkflowMismatch},
		{name: "python filename", tool: "python", example: file + `python3 -c 'import json; assert "items" in json.load(open("report.json", encoding="utf-8"))'`, status: report.WorkflowMatch},
		{name: "python other file", tool: "python", example: file + `python3 -I -c 'import json; json.load(open("other.json"))["items"]'`, status: report.WorkflowUnverified, reason: report.WorkflowLink},
		{name: "python pipe", tool: "python", example: put + ` | python3 -I -c 'import json, sys; json.load(sys.stdin)["missing"]'`, status: report.WorkflowMismatch},
		{name: "python helper", tool: "python", example: file + "python3 -I ./scripts/check.py report.json", helper: "scripts/check.py", body: "import json, sys\ndoc = json.load(open(sys.argv[1]))\nassert 'items' in doc\n", status: report.WorkflowMatch},
		{name: "python helper with literal path", tool: "python", example: file + "python3 -I ./scripts/check.py", helper: "scripts/check.py", body: "import json\nassert 'items' in json.load(open('report.json'))\n", status: report.WorkflowMatch},
		{name: "python dynamic", tool: "python", example: file + `python3 -I -c 'import json; assert key in json.load(open("report.json"))'`, status: report.WorkflowUnverified, reason: report.WorkflowConsumer},
		{name: "python inverted membership", tool: "python", example: file + `python3 -I -c 'import json; assert "items" not in json.load(open("report.json"))'`, status: report.WorkflowUnverified, reason: report.WorkflowConsumer},
		{name: "python shadowed", tool: "python", example: file + `python3 -c 'import json; json.load(open("report.json"))["items"]'`, helper: "json.py", status: report.WorkflowUnverified, reason: report.WorkflowRuntime},
		{name: "node filename", tool: "javascript", example: file + callNode + assertNode + `"report.json", "utf8")), "items"))'`, status: report.WorkflowMatch},
		{name: "node argv", tool: "javascript", example: file + callNode + assertNode + `process.argv[1], "utf8")), "missing"))' report.json`, status: report.WorkflowMismatch},
		{name: "node pipe", tool: "javascript", example: put + " | " + callNode + assertNode + `0, "utf8")), "items"))'`, status: report.WorkflowMatch},
		{name: "node helper", tool: "javascript", example: file + "node ./scripts/check.cjs report.json", helper: "scripts/check.cjs", body: "const fs = require('node:fs');\nconst data = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));\nif (!Object.hasOwn(data, 'items')) process.exit(1);\n", status: report.WorkflowMatch},
		{name: "node dynamic", tool: "javascript", example: file + callNode + assertNode + `"report.json", "utf8")), key))'`, status: report.WorkflowUnverified, reason: report.WorkflowConsumer},
		{name: "node runtime", tool: "javascript", example: file + `node -e '` + assertNode + `"report.json", "utf8")), "items"))'`, helper: "package.json", body: `{"type":"module"}`, status: report.WorkflowUnverified, reason: report.WorkflowRuntime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := workflowDirectory(t, workflowHeader+"```sh\n"+tc.example+"\n```\n", tc.helper, tc.body)
			run, _ := s.Scan(t.Context(), Path(root))
			section := run.Targets[0].Analysis.SkillWorkflows
			if section == nil || len(section.Examples) != 1 {
				t.Fatalf("example not recognized: %+v", section)
			}

			expect, reason := tc.status, tc.reason
			if reason != report.WorkflowRuntime && (tc.tool == "python" && !python || tc.tool == "javascript" && !node) {
				expect, reason = report.WorkflowUnverified, report.WorkflowParserMissing
			}
			got := section.Examples[0]
			if got.ConsumerTool != tc.tool || got.Status != expect || got.Reason != reason {
				t.Fatalf("got %s %s/%s, want %s %s/%s", got.ConsumerTool, got.Status, got.Reason, tc.tool, expect, reason)
			}
			if expect == report.WorkflowMatch && strings.Contains(tc.name, "helper") &&
				(got.ConsumerSource == nil || got.ConsumerSource.Location.Path != tc.helper) {
				t.Fatal("captured consumer has no source evidence")
			}
			if err := report.ValidateSealedRun(run); err != nil {
				t.Fatal(err)
			}
		})
	}
}
