package harness_test

import (
	"fmt"
	"strings"
	"testing"
)

func TestRepositoryWorkingDirectory(t *testing.T) {
	for _, tc := range []struct{ name, cwd string }{
		{"dot", "."},
		{"dot_slash", "./"},
		{"workspace", "${workspaceFolder}"},
		{"workspace_slash", "${workspaceFolder}/"},
		{"workspace_dot", "${workspaceFolder}/."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const tasks = `{"version":"2.0.0","tasks":[{
				"label":"show","type":"process","command":"sh",
				"args":["show.sh"],"options":{"cwd":%q}
			}]}`
			r, g := repositoryGraph(t, map[string]string{
				".vscode/tasks.json": fmt.Sprintf(tasks, tc.cwd),
				"show.sh":            "echo ok\n",
			})
			if len(r.Entries) != 1 {
				t.Fatalf("got %d entries, want one task", len(r.Entries))
			}
			if gap := r.Entries[0].Gap; gap != "" || len(g.Edges) != 1 {
				t.Fatalf("cwd %q produced gap %q and %d edges, want one resolved edge", tc.cwd, gap, len(g.Edges))
			}
			for _, c := range g.Components {
				if c.ID == g.Edges[0].To && c.Path == "show.sh" {
					return
				}
			}
			t.Fatalf("cwd %q did not resolve to show.sh", tc.cwd)
		})
	}
}

func TestRepositoryCycleMembership(t *testing.T) {
	for _, labels := range [][]string{{"start", "A", "B", "C"}, {"C", "B", "start", "A"}} {
		deps := map[string]string{"start": "A", "A": "B", "B": "A", "C": "C"}
		tasks := make([]string, 0, len(labels))
		for _, label := range labels {
			tasks = append(tasks, fmt.Sprintf(`{"label":%q,"dependsOn":%q}`, label, deps[label]))
		}
		r, _ := repositoryGraph(t, map[string]string{".vscode/tasks.json": `{"tasks":[` + strings.Join(tasks, ",") + `]}`})
		if len(r.Entries) != len(labels) {
			t.Fatalf("got %d entries, want %d tasks", len(r.Entries), len(labels))
		}
		for i, label := range labels {
			inCycle := label != "start"
			if gap := r.Entries[i].Gap; (gap == "task_cycle") != inCycle {
				t.Errorf("task %q has gap %q, want cycle membership %t", label, gap, inCycle)
			}
		}
	}
}

func TestRepositoryDataArguments(t *testing.T) {
	const tasks = `{"tasks":[{"label":"show","type":"process","command":"sh","args":["show.sh","1.2.3","--config=./data.json"]}]}`
	files := map[string]string{".vscode/tasks.json": tasks, "show.sh": "echo ok", "data.json": "{}"}
	r, g := repositoryGraph(t, files)
	if len(r.Entries) != 1 || r.Entries[0].Gap != "" || len(g.Edges) != 2 || g.Edges[1].Relation != "data" {
		t.Fatalf("entries=%+v edges=%+v", r.Entries, g.Edges)
	}
	delete(files, "data.json")
	r, g = repositoryGraph(t, files)
	if r.Entries[0].Gap != "candidate_data_not_captured" || len(g.References) != 2 || g.References[1].Reason != r.Entries[0].Gap {
		t.Fatalf("entries=%+v references=%+v", r.Entries, g.References)
	}
}

func TestRepositoryImportCycleOnlyMarksCyclicEdge(t *testing.T) {
	r, _ := repositoryGraph(t, map[string]string{
		"CLAUDE.md": "@CLAUDE.md\n@notes.md\n",
		"notes.md":  "Notes",
	})
	var gaps []string
	for _, entry := range r.Entries {
		if entry.Event == "import" {
			gaps = append(gaps, entry.Gap)
		}
	}
	if len(gaps) != 2 || gaps[0] != "dependency_cycle" || gaps[1] != "" {
		t.Fatalf("import gaps: %q", gaps)
	}
}

func TestRepositoryTaskScalarTypes(t *testing.T) {
	for _, tc := range []struct{ field, label string }{
		{`"dependsOn":123`, `"123"`},
		{`"dependsOn":["123"]`, `123`},
		{`"command":123`, `"123"`},
		{`"command":"echo ok","options":{"cwd":123}`, `"123"`},
	} {
		tasks := fmt.Sprintf(`{"tasks":[{"label":"start",%s},{"label":%s,"command":"echo ok"}]}`, tc.field, tc.label)
		r, g := repositoryGraph(t, map[string]string{".vscode/tasks.json": tasks})
		if len(r.Entries) != 2 || r.Entries[0].Gap == "" || len(g.Edges) != 0 {
			t.Errorf("%s unexpectedly resolved: %+v, edges=%v", tasks, r.Entries, g.Edges)
		}
	}
}

func TestRepositoryRejectsNumericLaunchAndBuildFields(t *testing.T) {
	for _, tc := range []struct{ file, config, gap string }{
		{".devcontainer/devcontainer.json", `{"postStartCommand":123}`, "invalid_lifecycle_command"},
		{".devcontainer/devcontainer.json", `{"dockerFile":123}`, "invalid_build_path"},
		{".mcp.json", `{"mcpServers":{"tool":{"command":123}}}`, "unsupported_server"},
	} {
		r, g := repositoryGraph(t, map[string]string{tc.file: tc.config, ".devcontainer/123": "data"})
		if len(r.Entries) != 1 || r.Entries[0].Gap != tc.gap || r.Entries[0].External || len(g.Edges) != 0 {
			t.Errorf("%s yielded entries=%+v edges=%+v", tc.config, r.Entries, g.Edges)
		}
	}
}
