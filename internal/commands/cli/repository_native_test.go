//go:build !coreonly && cgo

package cli_test

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/scout/report"
)

func TestRepositoryLocalAction(t *testing.T) {
	tree := func(body string) string {
		return worktree(t, map[string]string{
			".github/workflows/test.yml":        "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/local\n",
			".github/actions/local/action.yaml": "name: test\ndescription: inert\nruns:\n  using: node24\n  main: index.js\n",
			".github/actions/local/index.js":    body,
		})
	}
	a, b := tree("// before\n"), tree("// after\n")
	var d report.Document
	if err := json.Unmarshal(repositoryCLI(t, 1, "compare", "--coverage", "selected", "--format", "json", a, b), &d); err != nil || d.Validate() != nil {
		t.Fatal(err, d.Validate())
	}
	changes := d.Run.Comparison.Repository.Changes
	if len(changes) != 2 || changes[1].Declaration != ".github/workflows/test.yml" {
		t.Fatal(changes)
	}
	summary := repositoryCLI(t, 1, "compare", "--pr-head", "example/demo@"+strings.Repeat("a", 40), a, b)
	if !strings.Contains(string(summary), "dependency_changed") {
		t.Fatal("PR summary missing repository change")
	}
}

func TestRepositoryWorkflowR10R13R14(t *testing.T) {
	const file = ".github/workflows/test.yml"
	const called = "on: workflow_call\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: sh ./check.sh\n"
	const caller = "on: workflow_dispatch\njobs:\n  review:\n    permissions:\n      contents: read\n    uses: ./.github/workflows/reused.yml\n    secrets: inherit\n"
	const external = "on: push\njobs:\n  review:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: fixture/unit@refs/tags/demo\n        if: github.event_name == 'push'\n        with:\n          value: ${{ secrets.PRIVATE_ONLY_3983 }}\n"
	for _, tc := range []struct {
		name  string
		files map[string]string
		code  int
		event string
	}{
		{"manual", map[string]string{file: caller, ".github/workflows/reused.yml": called, "check.sh": "# inert\n"}, 1, "uses_local"},
		{"external", map[string]string{file: external}, 1, "external_tag"},
		{"condition", map[string]string{file: strings.ReplaceAll(external, "github.event_name == 'push'", "unknown()")}, 2, "external_tag"},
		{"missing", map[string]string{file: caller}, 2, "uses_local"},
		{"js", map[string]string{"AGENTS.md": "Run node ./lib/check.js", "lib/check.js": "import './next.js';\n", "lib/next.js": "// inert\n"}, 1, "script_import"},
		{"missing_commonjs", map[string]string{"AGENTS.md": "Run node ./lib/check.js", "lib/check.js": "require('./missing.js');\n"}, 2, "script_import"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := worktree(t, tc.files)
			data := repositoryCLI(t, tc.code, "scan", "--files", "activation", "--coverage", "selected", "--format", "json", tree)
			var d report.Document
			if json.Unmarshal(data, &d) != nil || d.Validate() != nil || strings.Contains(string(data), "PRIVATE_ONLY_3983") {
				t.Fatal("invalid or unredacted report")
			}
			a := d.Run.Targets[0].Analysis
			found := false
			for _, e := range a.Repository.Entries {
				if e.Event == tc.event {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing %s: %+v", tc.event, a.Repository)
			}
		})
	}
}

func TestRepositoryCompositeR10(t *testing.T) {
	const metadata = "name: example\ndescription: inert\nruns:\n  using: composite\n  steps:\n    - uses: fixture/unit@refs/tags/demo\n    - run: sh ./check.sh\n      shell: bash\n    - run: sh ${{ github.action_path }}/local.sh\n      shell: bash\n"
	files := map[string]string{"tools/step/action.yml": metadata, "check.sh": "# inert\n", "tools/step/local.sh": "# inert\n"}
	for _, called := range []bool{false, true} {
		want, targets := 0, 2
		if called {
			files[".github/workflows/action.yml"] = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./tools/step\n"
			want, targets = 1, 3
		}
		var d report.Document
		data := repositoryCLI(t, want, "scan", "--files", "activation", "--coverage", "selected", "--format", "json", worktree(t, files))
		if json.Unmarshal(data, &d) != nil || d.Validate() != nil || d.Run.State != report.RunComplete {
			t.Fatal("invalid composite report")
		}
		a := d.Run.Targets[0].Analysis
		if a.Repository.Targets != targets {
			t.Fatal(a.Repository)
		}
		for i, e := range a.Repository.Entries {
			if a.Components.Components[i].Host == "github-action" && (e.Review || e.Condition != "requires_caller") {
				t.Fatal(e)
			}
		}
	}
}

func TestRepositoryWorkflowDeltaR10R11(t *testing.T) {
	const name = ".github/workflows/test.yml"
	const original = "on: push\njobs:\n  test:\n    permissions:\n      contents: read\n    runs-on: ubuntu-latest\n    steps:\n      - uses: fixture/unit@refs/tags/test\n"
	a := worktree(t, map[string]string{name: original})
	for _, pair := range []struct{ old, next, kind string }{{"contents: read", "contents: write", "permissions_changed"}, {"fixture/unit", "fixture/other", "step_changed"}, {"on: push", "on: workflow_dispatch", "events_changed"}} {
		b := worktree(t, map[string]string{name: strings.Replace(original, pair.old, pair.next, 1)})
		var d report.Document
		data := repositoryCLI(t, 1, "compare", "--changes", "activation", "--coverage", "selected", "--format", "json", a, b)
		if json.Unmarshal(data, &d) != nil || d.Validate() != nil {
			t.Fatal("invalid delta")
		}
		found := false
		for _, change := range d.Run.Comparison.Repository.Changes {
			if change.Kind == pair.kind {
				found = true
			}
		}
		if !found {
			t.Fatal(d.Run.Comparison.Repository)
		}
	}
}

func TestRepositoryClientFields(t *testing.T) {
	for _, tc := range []struct{ file, text, key string }{
		{".github/instructions/src.instructions.md", "---\napplyTo: \"src/**\"\n---\nNotes\n", "applyTo"},
		{".codex/config.toml", "notify = [\"sh\", \"./handler.sh\"]\n", "notify"},
	} {
		root := worktree(t, map[string]string{tc.file: tc.text, "handler.sh": "# inert"})
		code := 1
		if tc.key == "notify" {
			// TOML source ranges remain whole-unit evidence.
			code = 2
		}
		data := repositoryCLI(t, code, "scan", "--format", "json", root)
		var d report.Document
		if json.Unmarshal(data, &d) != nil || d.Validate() != nil || strings.Contains(string(data), "uninterpreted_field") ||
			code == 2 && !strings.Contains(string(data), "toml_coarse_evidence") {
			t.Fatal("unexpected client metadata", tc.file)
		}
		files := d.Run.Targets[0].Analysis.Metadata.Files
		if len(files) != 1 || len(files[0].Fields) != 1 || files[0].Fields[0].Name != tc.key {
			t.Fatal(files)
		}
	}
}

func TestRepositoryWorkflowGlobals(t *testing.T) {
	const workflow = "on: push\npermissions:\n  contents: read\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
	tree := func(prefix string) string {
		return worktree(t, map[string]string{".github/workflows/test.yml": prefix + workflow})
	}
	for _, tc := range []struct{ before, after, change string }{
		{"", "# comment\n", ""},
		{"env:\n  STYLE: first\n", "env:\n  STYLE: second\n", "env_changed"},
		{"defaults:\n  run:\n    shell: bash\n", "defaults:\n  run:\n    shell: sh\n", "defaults_changed"},
		{"env:\n  STYLE: first\n", "env:\n  STYLE: ${{ secrets.PRIVATE_ONLY_3983 }}\n", "env_changed"},
	} {
		code := 0
		if tc.change != "" {
			code = 1
		}
		data := repositoryCLI(t, code, "compare", "--changes", "activation", "--coverage", "selected", "--format", "json", tree(tc.before), tree(tc.after))
		var d report.Document
		if json.Unmarshal(data, &d) != nil || d.Validate() != nil || strings.Contains(string(data), "PRIVATE_ONLY_3983") {
			t.Fatal("invalid delta or raw expression")
		}
		if strings.Contains(tc.after, "secrets.") && !strings.Contains(string(data), "secret_reference") {
			t.Fatal("missing reference observation")
		}
		changes := d.Run.Comparison.Repository.Changes
		if len(changes) != code || code == 1 && changes[0].Kind != tc.change {
			t.Fatal(changes)
		}
	}
}

func TestRepositoryLocalPluginDirectory(t *testing.T) {
	for _, name := range []string{".opencode/plugins/one.js", "nested/.opencode/tools/two.ts"} {
		a := staticReport(t, 2, worktree(t, map[string]string{name: `import "./missing.js";`})).Run.Targets[0].Analysis
		if len(a.Repository.Entries) < 2 || a.Coverage.CapturedFiles != 1 {
			t.Fatal(name, a.Repository)
		}
	}
	for _, entry := range []string{"demo/index.js", "demo/src/plugin.js"} {
		files := map[string]string{"opencode.json": `{"plugin":["./demo"]}`, entry: `import "./helper.js";`}
		if entry == "demo/src/plugin.js" {
			files["demo/package.json"] = `{"main":"./src/plugin.js"}`
		}
		staticReport(t, 2, worktree(t, files))
		files[filepath.Join(filepath.Dir(entry), "helper.js")] = "// inert"
		a := staticReport(t, 1, worktree(t, files)).Run.Targets[0].Analysis
		if a.Coverage.CapturedFiles != len(files) {
			t.Fatal(entry, a.Artifact.Files)
		}
	}
}
