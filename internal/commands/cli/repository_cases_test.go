package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/commands/cli"
	"github.com/skarm/scout/report"
)

func worktree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, value := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func staticReport(t *testing.T, expected int, root string, extra ...string) report.Document {
	t.Helper()
	args := make([]string, 0, 12+len(extra))
	args = append(args, "scan")
	if len(extra) == 0 || extra[0] != "--files" {
		args = append(args, "--files", "activation")
	}
	args = append(args, "--profile", "custom", "--checks", "none", "--coverage", "selected", "--format", "json")
	args = append(args, extra...)
	var d report.Document
	if err := json.Unmarshal(repositoryCLI(t, expected, append(args, root)...), &d); err != nil || d.Validate() != nil {
		t.Fatal(err, d.Validate())
	}
	return d
}

func TestRepositoryStaticContract(t *testing.T) {
	for _, c := range []struct {
		name          string
		files         map[string]string
		code, targets int
		gap           string
	}{
		{"mentions", map[string]string{"AGENTS.md": "Never run sh ./no.sh\n~~~sh\nRun sh ./no.sh\n~~~\n"}, 0, 0, ""},
		{"unsupported_example", map[string]string{"AGENTS.md": "~~~\nRun sh ./no.sh\n~~~\n"}, 2, 0, ""},
		{"nested", map[string]string{"a/AGENTS.md": "Run sh ./local.sh", "b/local.sh": "# inert"}, 2, 0, "handler_not_captured"},
		{"imports", map[string]string{"CLAUDE.md": "@docs/rules.md", "docs/rules.md": "@tips.md", "docs/tips.md": "Hello"}, 0, 2, ""},
		{"import_cycle", map[string]string{"CLAUDE.md": "@docs/rules.md", "docs/rules.md": "@../CLAUDE.md"}, 2, 2, "dependency_cycle"},
		{"malformed", map[string]string{".claude/settings.json": "// comments invalid\n{}"}, 2, 0, "configuration_mapping_unavailable"},
		{"container", map[string]string{".devcontainer/devcontainer.json": `{"postAttachCommand":{"hook":["sh","tools/run.sh"]}}`, "tools/run.sh": "# inert"}, 1, 1, ""},
		{"workspace", map[string]string{"review.code-workspace": "// folders\n" + `{"folders":[{"path":"one"},{"path":"two"}],"tasks":{"tasks":[{"label":"local","command":"sh ./run.sh","options":{"cwd":"${workspaceFolder:two}"}}]}}`, "two/run.sh": "# inert"}, 0, 1, ""},
		{"manual", map[string]string{".vscode/tasks.json": `{"tasks":[{"label":"manual","type":"shell","command":"sh ./run.sh"}]}`, "run.sh": "# inert"}, 0, 1, ""},
		{"compound", map[string]string{".vscode/tasks.json": `{"tasks":[{"label":"auto","dependsOn":"other","runOptions":{"runOn":"folderOpen"}},{"label":"other","command":"sh ./run.sh"}]}`, "run.sh": "# inert"}, 1, 1, ""},
		{"cycle", map[string]string{".vscode/tasks.json": `{"tasks":[{"label":"A","dependsOn":"B"},{"label":"B","dependsOn":"A"}]}`}, 2, 0, "task_cycle"},
		{"cwd", map[string]string{".vscode/tasks.json": `{"tasks":[{"label":"local","command":"sh ./run.sh","options":{"cwd":"nested"}}]}`, "nested/run.sh": "# inert"}, 0, 1, ""},
		{"unknown", map[string]string{".vscode/tasks.json": `{"tasks":[{"label":"manual","type":"custom","command":"other"}]}`}, 2, 0, "unsupported_task_type"},
		{"empty", map[string]string{".git": "gitdir: ../ignored", "other.txt": "unused"}, 0, 0, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := staticReport(t, c.code, worktree(t, c.files))
			r := d.Run.Targets[0].Analysis.Repository
			if c.name == "unsupported_example" && len(d.Run.Targets[0].Analysis.Components.References) != 0 {
				t.Fatal("example became a required dependency")
			}
			if r.Targets != c.targets || c.gap != "" && (len(r.Entries) == 0 || r.Entries[0].Gap != c.gap) {
				t.Fatalf("%+v", r)
			}
		})
	}
}

func TestRepositoryLimitsAndBoundaries(t *testing.T) {
	root := worktree(t, map[string]string{"a": "a", "b": "b"})
	staticReport(t, 2, root, "--max-entries", "1", "--max-files", "1")
	repositoryCLI(t, 2, "scan", "--state=", "--profile", "custom", "--checks", "none", root)
	repositoryCLI(t, 2, "scan", "--config", filepath.Join(root, "a"), root)
	root = worktree(t, map[string]string{"AGENTS.md": "Run sh ./x.sh", "other.sh": "# inert"})
	if err := os.Symlink("other.sh", filepath.Join(root, "x.sh")); err != nil {
		t.Skip(err)
	}
	d := staticReport(t, 2, root)
	if d.Run.Targets[0].Analysis.Repository.Entries[0].Gap != "symlink_refused" {
		t.Fatal("symlink not reported")
	}
	clean := worktree(t, map[string]string{"README.md": "hello"})
	if cli.Run(t.Context(), []string{"scan", "-R", "--profile", "custom", "--checks", "none", clean}, failWriter{}, &strings.Builder{}) != 2 {
		t.Fatal("writer failure accepted")
	}
}

func TestRepositoryFormattingDelta(t *testing.T) {
	a := worktree(t, map[string]string{".vscode/tasks.json": `{"tasks":[]}`})
	b := worktree(t, map[string]string{".vscode/tasks.json": "// comment\n{ \"tasks\": [] }"})
	args := []string{"compare", "--profile", "custom", "--checks", "none", "--coverage", "selected", "--format", "json"}
	repositoryCLI(t, 1, append(args, a, b)...)
	var d report.Document
	if err := json.Unmarshal(repositoryCLI(t, 0, append(args, "--changes", "activation", a, b)...), &d); err != nil {
		t.Fatal(err)
	}
	delta := d.Run.Comparison.Repository
	if delta.Version != "repository-delta/v1" || d.Run.Comparison.AlgorithmVersion != delta.Version {
		t.Fatalf("comparison version %q, repository delta %q", d.Run.Comparison.AlgorithmVersion, delta.Version)
	}
	if len(delta.Files) != 1 || len(delta.Changes) != 0 {
		t.Fatal(delta)
	}
}

func TestRepositoryNestedRootsAndWorkers(t *testing.T) {
	files := map[string]string{
		"AGENTS.md":            "Shared context",
		"a/AGENTS.md":          "Other instructions",
		"a/AGENTS.override.md": "Run sh ./local.sh",
		"a/local.sh":           "# inert A",
		"b/AGENTS.md":          "Run sh ./local.sh",
		"b/local.sh":           "# inert B",
		"b/CLAUDE.md":          "@docs/context.md",
		"b/docs/context.md":    "Notes",
		"b/.vscode/tasks.json": `{"tasks":[{"label":"manual","type":"process","command":"sh","args":["./local.sh","./example.txt"]}]}`,
		"b/example.txt":        "input",
	}
	first := staticReport(t, 1, worktree(t, files), "--workers", "1")
	second := staticReport(t, 1, worktree(t, files), "--workers", "3")
	a, b := first.Run.Targets[0].Analysis, second.Run.Targets[0].Analysis
	if !reflect.DeepEqual(a.Components, b.Components) || !reflect.DeepEqual(a.Repository, b.Repository) || !reflect.DeepEqual(first.Evaluation.Reasons, second.Evaluation.Reasons) || first.Evaluation.Decision != second.Evaluation.Decision {
		t.Fatal("repository observations depend on worker count or absolute path")
	}
	paths := map[string]string{}
	overridden := false
	for _, c := range a.Components.Components {
		paths[c.ID] = c.Path
		if c.Path == "a/AGENTS.md" && c.Activation == "overridden_in_directory" {
			overridden = true
		}
	}
	roles := map[string]int{}
	for _, e := range a.Components.Edges {
		roles[e.Relation]++
		if e.Confidence == "" || strings.SplitN(paths[e.From], "/", 2)[0] != strings.SplitN(paths[e.To], "/", 2)[0] {
			t.Fatal(e)
		}
	}
	if !overridden || !reflect.DeepEqual(roles, map[string]int{"implementation": 1, "data": 1, "model_instruction": 2, "import": 1}) {
		t.Fatal(overridden, roles)
	}
}

func TestRepositoryScopesR07R09R16(t *testing.T) {
	files := map[string]string{
		"AGENTS.md":                   "root",
		"project/.git":                "gitdir: ../ignored",
		"project/AGENTS.md":           "local",
		"project/src/AGENTS.md":       "nested",
		"project/.vscode/tasks.json":  `{"tasks":[{"label":"open","command":"sh ${workspaceFolder}/run.sh","options":{"cwd":"src"},"linux":{"command":"sh ../linux.sh"},"osx":{"command":"sh ../osx.sh"},"runOptions":{"runOn":"folderOpen"}}]}`,
		"project/.vscode/launch.json": `{"configurations":[{"preLaunchTask":"open"}]}`,
		"project/run.sh":              "# inert", "project/linux.sh": "# inert", "project/osx.sh": "# inert",
	}
	a := staticReport(t, 1, worktree(t, files)).Run.Targets[0].Analysis
	if !reflect.DeepEqual(a.Repository.Worktrees, []string{"project"}) || a.Repository.Targets != 3 {
		t.Fatal(a.Repository)
	}
	for i, e := range a.Repository.Entries {
		if a.Components.Components[i].Path == "project/src/AGENTS.md" && !reflect.DeepEqual(e.Scopes, []string{"project/AGENTS.md"}) {
			t.Fatal(e)
		}
	}
	files["project/src/AGENTS.md"] = "Run sh ../../run.sh"
	files["run.sh"] = "# inert"
	b := staticReport(t, 2, worktree(t, files)).Run.Targets[0].Analysis
	for _, e := range b.Repository.Entries {
		if e.Gap == "different_worktree" {
			return
		}
	}
	t.Fatal("cross-worktree reference was not rejected")
}

func TestRepositoryExecutableModeR11(t *testing.T) {
	a, b := worktree(t, map[string]string{"data.sh": "# inert\n"}), worktree(t, map[string]string{"data.sh": "# inert\n"})
	name := filepath.Join(b, "data.sh")
	if err := os.Chmod(name, 0o700); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(name); err != nil || st.Mode().Perm()&0o111 == 0 {
		t.Skip("no execution bit")
	}
	var d report.Document
	data := repositoryCLI(t, 1, "compare", "--changes", "activation", "--profile", "custom", "--checks", "none", "--coverage", "selected", "--format", "json", a, b)
	if json.Unmarshal(data, &d) != nil || d.Validate() != nil || d.Run.Comparison.Repository.Changes[0].Kind != "executable_changed" {
		t.Fatal(d.Evaluation)
	}
}

func TestRepositoryWorkspaceR09(t *testing.T) {
	const name = "multi.code-workspace"
	const config = `{"folders":[{"path":"one"},{"path":"two"}],"tasks":{"tasks":[{"label":"prepare","type":"process","command":"sh","args":["./check.sh"],"options":{"cwd":"${workspaceFolder:two}"}}]},"launch":{"configurations":[{"preLaunchTask":"prepare","postDebugTask":"prepare"}]}}`
	files := map[string]string{name: config, "one/check.sh": "# other", "two/check.sh": "# inert"}
	a := staticReport(t, 0, worktree(t, files)).Run.Targets[0].Analysis
	if len(a.Components.Edges) != 3 || a.Repository.Targets != 1 || a.Repository.Outside != 1 {
		t.Fatal(a.Repository)
	}
	for _, v := range a.Artifact.Files {
		if v.Path == "one/check.sh" {
			t.Fatal("captured unrelated folder")
		}
	}
	for _, v := range []string{strings.Replace(config, `"preLaunchTask":"prepare"`, `"preLaunchTask":"missing"`, 1), `{"folders":[],"tasks":false}`, `{"launch":{"configurations":false}}`} {
		a = staticReport(t, 2, worktree(t, map[string]string{name: v, "two/check.sh": "# inert"})).Run.Targets[0].Analysis
		if a.Validation.Completeness == report.Complete {
			t.Fatal("invalid workspace marked complete")
		}
	}
}

func TestRepositoryCompactJSONAndDefaultLimits(t *testing.T) {
	root := worktree(t, map[string]string{"a.txt": "ordinary", "b.txt": "ordinary"})
	raw := repositoryCLI(t, 0, "scan", "--profile", "custom", "--checks", "none", "--coverage", "selected", "--format", "json", root)
	var d report.Document
	if err := json.Unmarshal(raw, &d); err != nil || d.Validate() != nil {
		t.Fatal(err, d.Validate())
	}
	limits := d.Run.Plan.Limits
	if limits == nil || limits.Capture.MaxFiles < 10_000 || limits.Capture.MaxEntries < 10_032 ||
		limits.MaxCaptureFiles < 10_000 || limits.MaxCaptureEntries < 10_032 {
		t.Fatalf("insufficient default file or entry budget: %+v", limits)
	}
	want, err := json.Marshal(d)
	if err != nil || string(raw) != string(want)+"\n" {
		t.Fatalf("expected compact JSON and one newline: %v", err)
	}
}

func TestRepositoryClientLocations(t *testing.T) {
	for _, name := range []string{".github/mcp.json", ".github/copilot/settings.json", "nested/.github/copilot/settings.local.json"} {
		a := staticReport(t, 2, worktree(t, map[string]string{name: `{"servers":{"demo":{"command":"node","args":["./missing.js"]}}}`})).Run.Targets[0].Analysis
		if a.Coverage.CapturedFiles != 1 || a.Repository.Entries[0].Gap == "" {
			t.Fatal(name, a.Repository)
		}
	}
	for _, command := range []string{`["sh","./check.sh"]`, `"sh ./check.sh"`} {
		files := map[string]string{
			"opencode.json": `{"mcp":{"demo":{"command":` + command + `,"cwd":"sub"}}}`,
			"check.sh":      "# wrong directory",
		}
		staticReport(t, 2, worktree(t, files))
		files["sub/check.sh"] = "# correct"
		a := staticReport(t, 1, worktree(t, files)).Run.Targets[0].Analysis
		if a.Repository.Outside != 1 || a.Artifact.Files[1].Path != "sub/check.sh" {
			t.Fatal(a.Artifact.Files)
		}
	}
}

func TestRepositoryScriptWorkingDirectories(t *testing.T) {
	tree := func(body string) string {
		return worktree(t, map[string]string{
			".vscode/tasks.json": `{"tasks":[{"label":"A","command":"sh ../common.sh","options":{"cwd":"a"}},{"label":"B","command":"sh ../common.sh","options":{"cwd":"b"}}]}`,
			"common.sh":          "sh ./run.sh\n", "a/run.sh": body, "b/run.sh": "# other",
		})
	}
	data := repositoryCLI(t, 1, "compare", "--coverage", "selected", "--files", "activation", "--profile", "custom", "--checks", "none", "--format", "json", tree("# first"), tree("# second"))
	var d report.Document
	if json.Unmarshal(data, &d) != nil || d.Validate() != nil {
		t.Fatal("invalid comparison")
	}
	a := d.Run.Targets[1].Analysis
	changes := d.Run.Comparison.Repository.Changes
	if len(changes) != 2 || changes[0].Target != "a/run.sh" || changes[1].Key != a.Repository.Entries[0].Key {
		t.Fatal(changes)
	}
}

func TestRepositoryOverrideIsLocalToCodexR07(t *testing.T) {
	root := worktree(t, map[string]string{
		"CLAUDE.md":          "@AGENTS.md\n",
		"AGENTS.md":          "Run sh ./check.sh\n",
		"AGENTS.override.md": "Replacement\n",
		"check.sh":           "# inert\n",
	})
	a := staticReport(t, 1, root).Run.Targets[0].Analysis
	seen := map[string]bool{}
	for i, e := range a.Repository.Entries {
		node := a.Components.Components[i]
		if node.Path != "AGENTS.md" || e.Event != "model_request" {
			continue
		}
		seen[node.Host] = true
		if e.Review != (node.Host == report.HostClaudeCode) || (e.Condition == "overridden_in_directory") != (node.Host == report.HostCodex) {
			t.Errorf("%s: %+v", node.Host, e)
		}
	}
	if !seen[report.HostClaudeCode] || !seen[report.HostCodex] {
		t.Fatalf("missing interpretation: %v", seen)
	}
}

func TestRepositoryInheritedTaskDirectoryR05R09(t *testing.T) {
	root := worktree(t, map[string]string{
		".vscode/tasks.json": `{"options":{"cwd":"tools"},"tasks":[{"label":"build","command":"sh ./build.sh"}]}`,
		"build.sh":           "# unrelated\n",
	})
	a := staticReport(t, 2, root).Run.Targets[0].Analysis
	if len(a.Components.References) != 1 || a.Components.References[0].Status != report.ReferenceUnresolved {
		t.Fatalf("missing inherited target: %+v", a.Components.References)
	}
	if err := os.Mkdir(filepath.Join(root, "tools"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeOperatorFixture(t, filepath.Join(root, "tools", "build.sh"), []byte("# implementation\n"))
	a = staticReport(t, 0, root).Run.Targets[0].Analysis
	if len(a.Components.Edges) != 1 || a.Components.Components[1].Path != "tools/build.sh" || a.Repository.Outside != 1 {
		t.Fatalf("task graph: %+v", a.Components)
	}
}
