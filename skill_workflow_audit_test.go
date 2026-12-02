//nolint:testpackage // Reuses scanner and fixture helpers for the workflow regression matrix.
package scout

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/report"
)

func TestSkillWorkflowRuntimeEdgeCases(t *testing.T) {
	opts := basicOptions()
	python := frontend.BackendFor("python").Available
	node := scriptsyntax.Available()
	opts.Checks.Python = python
	s := testScanner(t, opts)

	const (
		pythonLaunch = "python3 -I -S ./out.py > report.json"
		nodeJS       = "node ./out.js > report.json"
		nodeTS       = "node ./out.ts > report.json"
		goLaunch     = "go run ./out.go > report.json"
		sqlLaunch    = "sqlite3 -batch -list -noheader -init ./empty.sql :memory: < out.sql > report.json"
		pwshLaunch   = "pwsh -NoProfile -NonInteractive -File ./out.ps1 > report.json"
		jsBody       = "console.log(JSON.stringify({items:null}));\n"
		tsBody       = "console.log(JSON.stringify({items:null} as const));\n"
		goBody       = "package main\nimport \"fmt\"\nfunc main(){ fmt.Println(`{\"items\":1}`) }\n"
	)

	for _, tc := range []struct {
		name, launch, file, body, key string
		extras                        map[string]string
		want                          report.SkillWorkflowStatus
		reason                        report.SkillWorkflowReason
		available                     bool
	}{
		{"shell/explicit-local", "sh ./out.sh > report.json", "out.sh", "printf '%s\\n' '{\"items\":0}'", "items", nil, report.WorkflowMatch, "", true},
		{"shell/current-directory", "sh out.sh > report.json", "out.sh", "printf '%s\\n' '{\"items\":0}'", "items", nil, report.WorkflowMatch, "", true},
		{"python/unexpected-indent", pythonLaunch, "out.py", "import json\n print(json.dumps({'items':0}))\n", "items", nil, report.WorkflowUnverified, report.WorkflowOutput, python},
		{"python/implicit-octal-present", pythonLaunch, "out.py", "import json\nprint(json.dumps({'items':01}))\n", "items", nil, report.WorkflowUnverified, report.WorkflowOutput, python},
		{"python/implicit-octal-absent", pythonLaunch, "out.py", "import json\nprint(json.dumps({'other':01}))\n", "items", nil, report.WorkflowUnverified, report.WorkflowOutput, python},
		{"python/numeric-literals", pythonLaunch, "out.py", "import json; print(json.dumps({'items':[0_0, 0x_10, .5, 1e1_2, -2]}))\n", "items", nil, report.WorkflowMatch, "", python},
		{"python/encoding-key", pythonLaunch, "out.py", "import json\nprint(json.dumps({'coding:test':0}))\n", "coding:test", nil, report.WorkflowMatch, "", python},
		{"python/encoding-cookie", pythonLaunch, "out.py", "# comment\r\n# coding: latin-1\r\nimport json\r\nprint(json.dumps({'é':0}))\r\n", "é", nil, report.WorkflowUnverified, report.WorkflowOutput, python},
		{"javascript/invalid-package", nodeJS, "out.js", jsBody, "missing", map[string]string{"package.json": "{"}, report.WorkflowUnverified, report.WorkflowRuntime, node},
		{"javascript/nearest-package", "node ./nested/out.js > report.json", "nested/out.js", jsBody, "items", map[string]string{"package.json": "{", "nested/package.json": `{"type":"module"}`}, report.WorkflowMatch, "", node},
		{"javascript/escaped-key", nodeJS, "out.js", `console.log(JSON.stringify({"it\u0065ms":null}));`, "items", nil, report.WorkflowMatch, "", node},
		{"typescript/invalid-package", nodeTS, "out.ts", tsBody, "items", map[string]string{"package.json": "{"}, report.WorkflowUnverified, report.WorkflowRuntime, node},
		{"typescript/line-break-before-as", nodeTS, "out.ts", "console.log(JSON.stringify({items:null}\nas const));\n", "items", nil, report.WorkflowUnverified, report.WorkflowOutput, node},
		{"typescript/line-break-after-as", nodeTS, "out.ts", "console.log(JSON.stringify({items:null} as\nconst));\n", "items", nil, report.WorkflowMatch, "", node},
		{"go/invalid-module", goLaunch, "out.go", goBody, "items", map[string]string{"go.mod": "??? none\n"}, report.WorkflowUnverified, report.WorkflowRuntime, true},
		{"go/empty-module-path", goLaunch, "out.go", goBody, "items", map[string]string{"go.mod": "module \"\"\ngo 1.24\n"}, report.WorkflowUnverified, report.WorkflowRuntime, true},
		{"go/malformed-module-path", goLaunch, "out.go", goBody, "absent", map[string]string{"go.mod": "module \"example.com/bad path\"\ngo 1.24\n"}, report.WorkflowUnverified, report.WorkflowRuntime, true},
		{"go/valid-module", goLaunch, "out.go", goBody, "items", map[string]string{"go.mod": "module example.com/fixture\n\ngo 1.24\n"}, report.WorkflowMatch, "", true},
		{"go/workspace", goLaunch, "out.go", goBody, "absent", map[string]string{"go.work": "go 1.24\nuse ./missing\n"}, report.WorkflowUnverified, report.WorkflowRuntime, true},
		{"go/vendor-context", goLaunch, "out.go", goBody, "items", map[string]string{"go.mod": "module example.com/fixture\n\ngo 1.24\nrequire example.com/fixturedep v1.0.0\n", "vendor/modules.txt": ""}, report.WorkflowUnverified, report.WorkflowRuntime, true},
		{"sql/escaped-key", sqlLaunch, "out.sql", `SELECT '{"it\u0065ms":1}';`, "items", map[string]string{"empty.sql": ""}, report.WorkflowMatch, "", true},
		{"sql/single-quotes", sqlLaunch, "out.sql", `SELECT '{"O''Brien":1}';`, `O\u0027Brien`, map[string]string{"empty.sql": ""}, report.WorkflowMatch, "", true},
		{"sql/no-raw-carriage-return", sqlLaunch, "out.sql", "SELECT '{\r\"items\":1}';", "items", map[string]string{"empty.sql": ""}, report.WorkflowUnverified, report.WorkflowOutput, true},
		{"sql/crlf", sqlLaunch, "out.sql", "SELECT '{\r\n\"items\":1}';", "items", map[string]string{"empty.sql": ""}, report.WorkflowMatch, "", true},
		{"sql/extra-statement", sqlLaunch, "out.sql", "SELECT '{\"items\":1}'; SELECT '{}';", "items", map[string]string{"empty.sql": ""}, report.WorkflowUnverified, report.WorkflowOutput, true},
		{"powershell/single-quotes", pwshLaunch, "out.ps1", "\ufeffWrite-Output\t  '{\"O''Brien\":0}'\r\n", `O\u0027Brien`, nil, report.WorkflowMatch, "", true},
		{"powershell/adjacent-argument", pwshLaunch, "out.ps1", "Write-Output '{\"items\":1}' 'other'", "items", nil, report.WorkflowUnverified, report.WorkflowOutput, true},
		{"powershell/typographic-quotes", pwshLaunch, "out.ps1", "Write-Output '{\"items\":\"don’t\"}'", "items", nil, report.WorkflowUnverified, report.WorkflowOutput, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.available {
				t.Skip("selected build does not provide this source parser")
			}

			root := workflowDirectory(t, workflowMarkdown(tc.launch, tc.key, "report.json"), tc.file, tc.body)
			for name, content := range tc.extras {
				writeWorkflowFile(t, root, name, content)
			}

			run, _ := s.Scan(t.Context(), Path(root))
			section := run.Targets[0].Analysis.SkillWorkflows
			if section == nil || len(section.Examples) != 1 {
				t.Fatalf("missing workflow result: %+v", section)
			}

			got := section.Examples[0]
			if got.Status != tc.want || got.Reason != tc.reason {
				t.Fatalf("got %s/%s, want %s/%s", got.Status, got.Reason, tc.want, tc.reason)
			}
		})
	}
}

func TestSkillWorkflowPhysicalAdjacency(t *testing.T) {
	s := testScanner(t, basicOptions())
	code := workflowMarkdown("printf '%s\\n' '{\"items\":[]}' > report.json", "items", "report.json")
	code = strings.Replace(code, workflowMarker, workflowMarker+"\n\n[reference]: ./notes.md", 1)
	root := workflowDirectory(t, code, "", "")

	run, _ := s.Scan(t.Context(), Path(root))
	section := run.Targets[0].Analysis.SkillWorkflows
	if section == nil || len(section.Examples) != 1 || section.Examples[0].Reason != report.WorkflowExample {
		t.Fatalf("reference definition was treated as blank space: %+v", section)
	}
}

func TestSkillWorkflowRetainsOnlyReferencedInputs(t *testing.T) {
	s := testScanner(t, basicOptions())
	root := workflowDirectory(t, workflowMarkdown("sh ./zzz.sh > report.json", "items", "report.json"),
		"zzz.sh", "printf '%s\\n' '{\"items\":[]}'\n")

	payload := strings.Repeat("# harmless comment\n", 413)
	for i := range 70 {
		writeWorkflowFile(t, root, fmt.Sprintf("other/%02d.ps1", i), payload)
	}

	run, _ := s.Scan(t.Context(), Path(root))
	section := run.Targets[0].Analysis.SkillWorkflows
	if section == nil || section.Matches != 1 {
		t.Fatalf("unrelated helpers depleted the workflow input budget: %+v", section)
	}
}

func TestSkillWorkflowTypeScriptModuleBoundary(t *testing.T) {
	s := testScanner(t, basicOptions())
	root := t.TempDir()
	writeWorkflowFile(t, root, "node_modules/sample/SKILL.md",
		workflowMarkdown("node ./out.ts > report.json", "items", "report.json"))
	writeWorkflowFile(t, root, "node_modules/sample/out.ts", "console.log(JSON.stringify({items: null} as const));\n")

	run, _ := s.Scan(t.Context(), Path(root))
	section := run.Targets[0].Analysis.SkillWorkflows
	if section == nil || len(section.Examples) != 1 || section.Examples[0].Reason != report.WorkflowRuntime {
		t.Fatalf("accepted TS type stripping below node_modules: %+v", section)
	}
}

func TestSkillWorkflowCapturedDirectoryPaths(t *testing.T) {
	s := testScanner(t, basicOptions())
	const printf = "printf '%s\\n' '{\"items\":[]}' > "
	for _, tc := range []struct {
		name, output, directory string
		want                    report.SkillWorkflowStatus
	}{
		{"empty-directory-collision", "report.json", "report.json", report.WorkflowUnverified},
		{"directory-with-empty-child-collision", "report.json", "report.json/child", report.WorkflowUnverified},
		{"empty-directory-as-parent", "out/report.json", "out", report.WorkflowMatch},
		{"missing-parent", "out/report.json", "", report.WorkflowUnverified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := workflowDirectory(t, workflowMarkdown(printf+tc.output, "items", tc.output), "", "")
			baseline, _ := s.Scan(t.Context(), Path(root))

			if tc.directory != "" {
				if err := os.MkdirAll(filepath.Join(root, tc.directory), 0o750); err != nil {
					t.Fatal(err)
				}
			}

			run, _ := s.Scan(t.Context(), Path(root))
			analysis := run.Targets[0].Analysis
			section := analysis.SkillWorkflows
			if section == nil || len(section.Examples) != 1 || section.Examples[0].Status != tc.want {
				t.Fatalf("unexpected path verdict: %+v", section)
			}

			if analysis.Artifact.SnapshotSHA256 != baseline.Targets[0].Analysis.Artifact.SnapshotSHA256 {
				t.Fatal("directory-only observations changed the file content identity")
			}
		})
	}
}
