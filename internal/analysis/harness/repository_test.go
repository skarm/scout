package harness_test

import (
	"io/fs"
	"maps"
	"slices"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/harness"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/report"
)

func FuzzRepositoryPathAndTasks(f *testing.F) {
	f.Add(`{"tasks":[{"label":"A","dependsOn":"A"}]}`)
	f.Add(`{"tasks":[{"command":"sh ../demo.sh","runOptions":{"runOn":"folderOpen"}}]}`)
	f.Add("on: push\njobs:\n  test:\n    steps:\n      - if: false\n        run: sh ./a.sh\n")
	f.Add("// jsonc\n{\"tasks\":[{\"command\":\"sh ./a.sh\",},]}")
	f.Add("github.ref == 'refs/heads/main' && success()")
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 1<<16 {
			t.Skip()
		}
		for _, path := range []string{"inner/.vscode/tasks.json", ".github/workflows/test.yml"} {
			fuzzRepositoryDocument(t, path, raw)
		}
	})
}

func fuzzRepositoryDocument(t *testing.T, path, raw string) {
	t.Helper()
	a := artifact.NewFile(path, []byte(raw), false)
	r := &report.Repository{}
	b := harness.NewRepositoryBuilder(t.Context(), r)
	cache := document.NewRepositoryCache(parse.Defaults())
	for _, p := range b.Add(cache.Document(t.Context(), a, ""), nil) {
		if !fs.ValidPath(p) {
			t.Fatal(p)
		}
	}
	g := b.Finish([]report.File{a.Metadata()})
	if len(g.Edges) > g.Limits.Edges || len(g.Components) > g.Limits.Components {
		t.Fatal("unbounded graph")
	}
}

func repositoryGraph(t *testing.T, files map[string]string) (*report.Repository, report.ComponentGraph) {
	t.Helper()
	r := &report.Repository{}
	b := harness.NewRepositoryBuilder(t.Context(), r)
	options := frontend.DefaultOptions()
	options.YAML = frontend.BackendFor("yaml").Available
	registry, err := parse.WithFrontends(options)
	if err != nil {
		t.Fatal(err)
	}
	cache := document.NewRepositoryCache(registry)
	names := slices.Sorted(maps.Keys(files))
	inventory := make([]report.File, 0, len(names))
	for _, path := range names {
		a := artifact.NewFile(path, []byte(files[path]), false)
		b.Add(cache.Document(t.Context(), a, ""), names)
		inventory = append(inventory, a.Metadata())
	}
	return r, b.Finish(inventory)
}

func TestRepositoryTaskDependencies(t *testing.T) {
	r, g := repositoryGraph(t, map[string]string{
		".vscode/tasks.json": `{"tasks":[
   {"label":"start","dependsOn":["prep","missing"],"dependsOrder":"sequence","runOptions":{"runOn":"folderOpen"}},
   {"label":"prep","type":"process","command":"sh","args":["check.sh"],"options":{"cwd":"lib"},"linux":{"args":["other.sh"]}}
  ]}`,
		"lib/check.sh": "# check", "lib/other.sh": "# other",
	})
	if len(r.Entries) != 2 || r.Entries[0].Event != "folderOpen" || r.Entries[0].Order != "sequence" || r.Entries[0].Gap != "task_missing_or_ambiguous" {
		t.Fatalf("startup dependency: %+v", r.Entries)
	}
	if len(g.Edges) != 3 || len(g.References) != 4 || g.Edges[0].Relation != "depends_on" || g.Edges[0].To != r.Entries[1].ID {
		t.Fatalf("expected one task, two files and one unresolved reference: %+v", g.References)
	}
}

func TestRepositoryTaskCycle(t *testing.T) {
	r, _ := repositoryGraph(t, map[string]string{".vscode/tasks.json": `{"tasks":[{"label":"A","dependsOn":"B"},{"label":"B","dependsOn":"A"}]}`})
	if len(r.Entries) != 2 || r.Entries[0].Gap != "task_cycle" {
		t.Fatalf("cycle: %+v", r.Entries)
	}
}

func TestRepositorySharedImplementations(t *testing.T) {
	r, g := repositoryGraph(t, map[string]string{
		".claude/settings.json": `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"sh ./check.sh"}]}]}}`,
		".mcp.json":             `{"mcpServers":{"local":{"command":"sh","args":["check.sh"]},"remote":{"url":"https://EXAMPLE.invalid./mcp"}}}`,
		"CLAUDE.md":             "@notes.md\n\nRun `sh ./check.sh`\n```\nRun sh ./example.sh\n```\n",
		"notes.md":              "Notes", "check.sh": "# local",
	})
	if len(g.Edges) != 4 || len(r.Groups) != 1 || len(r.Entries) != 6 {
		t.Fatalf("shared implementation: %+v %+v", g.Edges, r.Entries)
	}
	found := false
	for _, e := range r.Entries {
		if e.Gap != "" {
			t.Errorf("unexpected gap: %+v", e)
		}
		if e.External && e.DomainSHA256 == artifact.Hash([]byte("example.invalid")) {
			found = true
		}
	}
	if !found {
		t.Fatal("missing normalized remote host digest")
	}
}

func TestRepositoryContainerBuildAndLifecycle(t *testing.T) {
	r, g := repositoryGraph(t, map[string]string{
		".devcontainer/devcontainer.json": `{"build":{"dockerfile":"Dockerfile"},"initializeCommand":["sh","init.sh"],"postCreateCommand":{"setup":"sh setup.sh"}}`,
		".devcontainer/Dockerfile":        "# local", "init.sh": "# host", "setup.sh": "# container",
	})
	if len(g.Edges) != 3 || len(r.Entries) != 3 {
		t.Fatalf("container refs: %+v", g.References)
	}
	for i, want := range []string{"host", "container", "container_build"} {
		if g.Components[i].Kind != want || !r.Entries[i].Review || r.Entries[i].Gap != "" {
			t.Errorf("%s: %+v", want, r.Entries[i])
		}
	}
}

func TestRepositoryDeclarationGaps(t *testing.T) {
	for _, tc := range []struct{ path, text, gap string }{
		{".lsp.json", `{"test":{}}`, "unsupported_server"},
		{".mcp.json", `{"mcpServers":[]}`, "unsupported_server_config"},
		{".mcp.json", `{"mcpServers":{"x":{"command":[]}}}`, "empty_command"},
		{".mcp.json", `{"mcpServers":{"x":{"command":"echo a && echo b"}}}`, "unsupported_shell"},
		{".claude/settings.json", `{"hooks":[]}`, "invalid_hooks"},
		{".claude/settings.json", `{"hooks":{"Unknown":[]}}`, "unknown_hook_event"},
		{".claude/settings.json", `{"hooks":{"SessionStart":[{"hooks":false}]}}`, "invalid_hook_group"},
		{".claude/settings.json", `{"hooks":{"SessionStart":[{"type":"unknown"}]}}`, "unsupported_hook"},
		{".vscode/launch.json", `{"configurations":[false]}`, "invalid_debug_configuration"},
		{".vscode/launch.json", `{"configurations":[{"postDebugTask":1}]}`, "invalid_debug_task"},
		{"project.code-workspace", `{"folders":[{"path":"../outside"}]}`, "unknown_workspace_folder"},
		{"project.code-workspace", `{"folders":[{"path":"a"},{"path":"a"}],"tasks":{}}`, "ambiguous_workspace_folders"},
		{".opencode/plugins/local/package.json", `{}`, "unsupported_plugin_entry"},
		{"opencode.json", `{"plugin":[""]}`, "invalid_plugin"},
		{"opencode.json", `{"instructions":["folder"]}`, "unsupported_component_path"},
		{".mcp.json", `{"mcpServers":{"x":{"url":"no-host"}}}`, "unknown_server_domain"},
		{".mcp.json", `{"mcpServers":{"x":{}}}`, "unsupported_server"},
		{".mcp.json", `{"mcpServers":{"x":{"command":"node","args":[false]}}}`, "dynamic_argument"},
		{".mcp.json", `{"mcpServers":{"x":{"command":"node","args":"file"}}}`, "invalid_arguments"},
		{".vscode/tasks.json", `{"tasks":[{"label":"A","runOptions":{"runOn":"unknown"},"command":"echo hello"}]}`, "unknown_run_condition"},
		{".vscode/tasks.json", `{"tasks":[{"label":"A","dependsOrder":"unknown","command":"echo hello"}]}`, "invalid_dependency_order"},
		{".github/instructions/local.instructions.md", "Text", "missing_apply_to"},
	} {
		r, _ := repositoryGraph(t, map[string]string{tc.path: tc.text})
		if len(r.Entries) != 1 || r.Entries[0].Gap != tc.gap {
			t.Errorf("%s expected %s, got %+v", tc.path, tc.gap, r.Entries)
		}
	}
}

func TestRepositoryWorkflowEventsAndRevisions(t *testing.T) {
	if !frontend.BackendFor("yaml").Available {
		t.Skip("YAML parser unavailable")
	}
	r, g := repositoryGraph(t, map[string]string{
		".github/workflows/build.yml": `on:
  push:
    paths: ["src/**"]
    branches: [main]
  custom_event: {}
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: org/tool@refs/tags/v1
      - uses: org/tool@refs/heads/main
      - uses: org/tool@0123456789012345678901234567890123456789
      - uses: ./action
`,
		"action/action.yaml": "runs:\n  using: node20\n  main: index.js\n",
		"action/index.js":    "// local",
	})
	events := map[string]bool{}
	for _, e := range r.Entries {
		events[e.Event] = true
		if e.Gap != "" {
			t.Errorf("%s: %s", e.Event, e.Gap)
		}
		if e.Event == "events" && (!slices.Contains(e.Signals, "paths") || !slices.Contains(e.Signals, "branches") || !slices.Contains(e.Signals, "other_event")) {
			t.Errorf("filters: %q", e.Signals)
		}
	}
	for _, want := range []string{"events", "external_tag", "external_branch", "external_commit", "uses_local", "main"} {
		if !events[want] {
			t.Errorf("missing %s in %v", want, events)
		}
	}
	if len(g.Edges) != 2 {
		t.Fatalf("local action references: %+v", g.References)
	}
}

func TestRepositoryWorkspaceResolvesNamedFolder(t *testing.T) {
	r, g := repositoryGraph(t, map[string]string{
		"project.code-workspace": `{"folders":[{"path":"app","name":"main"},{"path":"lib"}],"tasks":{"tasks":[{"label":"check","command":"sh check.sh","options":{"cwd":"${workspaceFolder:main}/tools"}}]}}`,
		"app/tools/check.sh":     "# check",
	})
	if len(g.Edges) != 1 || len(r.Entries) != 1 || r.Entries[0].Gap != "" || g.Components[1].Path != "app/tools/check.sh" {
		t.Fatalf("named folder: %+v %+v", g.References, r.Entries)
	}
}

func TestRepositoryShellWorkingDirectoryBoundary(t *testing.T) {
	r, g := repositoryGraph(t, map[string]string{
		".mcp.json": `{"mcpServers":{"x":{"command":["sh","main.sh"]}}}`,
		"main.sh":   "source ./lib.sh\n./local.sh\ncd sub\nsh unknown.sh\n",
		"lib.sh":    "# library", "local.sh": "# local", "unknown.sh": "# outside known cwd",
	})
	if len(g.Edges) != 3 || len(r.Entries) != 4 || r.Entries[3].Gap != "unknown_working_directory" {
		t.Fatalf("shell references: %+v %+v", g.References, r.Entries)
	}
}

func TestRepositoryInstructionConditions(t *testing.T) {
	if !frontend.BackendFor("yaml").Available {
		t.Skip("YAML parser unavailable")
	}
	for _, tc := range []struct{ header, condition, gap string }{
		{"alwaysApply: true", "always_context", ""},
		{"alwaysApply: false", "conditional_context", ""},
		{"globs: ['src/**']", "path_condition", ""},
		{"alwaysApply: 1", "unknown", "invalid_condition"},
		{"globs: []", "unknown", "invalid_condition"},
		{"globs: ['']", "unknown", "invalid_condition"},
	} {
		r, _ := repositoryGraph(t, map[string]string{".cursor/rules/local.mdc": "---\n" + tc.header + "\n---\nNotes\n"})
		if len(r.Entries) != 1 || r.Entries[0].Condition != tc.condition || r.Entries[0].Gap != tc.gap {
			t.Errorf("%s: %+v", tc.header, r.Entries)
		}
	}
}

func TestRepositoryOpenCodePluginResolution(t *testing.T) {
	r, g := repositoryGraph(t, map[string]string{
		"opencode.json":  `{"plugin":["./local","external"],"instructions":["notes.md"]}`,
		"local/index.js": "// local", "notes.md": "Notes",
	})
	if len(g.Edges) != 2 || len(r.Entries) != 4 || !r.Entries[2].External || r.Entries[3].Event != "context" {
		t.Fatalf("plugins: %+v %+v", r.Entries, g.References)
	}
}

func TestRepositoryClientHooks(t *testing.T) {
	for path, event := range map[string]string{
		".cursor/hooks.json": "unknown", ".gemini/settings.json": "unknown", ".qwen/settings.json": "unknown",
		".kimi-code/hooks.json": "unknown", ".github/hooks/client.json": "sessionStart",
	} {
		r, _ := repositoryGraph(t, map[string]string{path: `{"hooks":{"` + event + `":[{"bash":"echo hello","powershell":"echo hello"}]}}`})
		want := "unknown_hook_event"
		if event == "sessionStart" {
			want = "unsupported_powershell_hook"
		}
		if len(r.Entries) != 1 || r.Entries[0].Gap != want {
			t.Errorf("%s want %s: %+v", path, want, r.Entries)
		}
	}
}

func TestRepositoryHookFingerprintR11(t *testing.T) {
	fingerprint := func(permission, matcher, sibling string) string {
		t.Helper()
		r, _ := repositoryGraph(t, map[string]string{
			".claude/settings.json": `{"permissions":{"allow":["` + permission + `"]},"hooks":{"PreToolUse":[{"matcher":"` + matcher + `","hooks":[{"type":"command","command":"echo first"},{"type":"command","command":"echo ` + sibling + `"}]}]}}`,
		})
		if len(r.Entries) != 3 || r.Entries[0].Event != "PreToolUse" || r.Entries[0].Gap != "" {
			t.Fatal(r.Entries)
		}
		return r.Entries[0].Fingerprint
	}
	initial := fingerprint("Read", "Edit", "second")
	if initial != fingerprint("Write", "Edit", "third") {
		t.Fatal("unrelated field changed first hook")
	}
	if initial == fingerprint("Read", "Read", "second") {
		t.Fatal("matcher change lost")
	}
}

func TestRepositoryPlatformTaskDirectoryR09(t *testing.T) {
	r, g := repositoryGraph(t, map[string]string{
		".vscode/tasks.json": `{"options":{"cwd":"default"},"linux":{"options":{"cwd":"linux"}},"tasks":[{"label":"build","command":"sh ./build.sh"},{"label":"check","command":"sh ./check.sh","options":{"cwd":"local"},"linux":{"options":{"cwd":"override"}}}]}`,
		"default/build.sh":   "# generic", "linux/build.sh": "# platform",
		"local/check.sh": "# local", "override/check.sh": "# override",
	})
	if len(g.Edges) != 4 || len(r.Entries) != 2 || r.Entries[0].Gap != "" || r.Entries[1].Gap != "" {
		t.Fatalf("platform references: %+v", g.References)
	}
}

func TestRepositoryHookDisabledOnlyByBooleanFalse(t *testing.T) {
	for _, enabled := range []string{"true", "false", `"true"`, `"false"`, "null", "0"} {
		t.Run(enabled, func(t *testing.T) {
			r, _ := repositoryGraph(t, map[string]string{
				".gemini/settings.json": `{"hooks":{"enabled":` + enabled + `,"BeforeTool":[{"type":"command","command":"echo hello"}]}}`,
			})
			if len(r.Entries) != 1 || r.Entries[0].Event != "BeforeTool" {
				t.Fatalf("missing hook: %+v", r.Entries)
			}

			hook := r.Entries[0]
			disabled := enabled == "false"
			if (hook.Condition == "disabled") != disabled || hook.Review == disabled {
				t.Fatalf("enabled=%s: %+v", enabled, hook)
			}
		})
	}
}
