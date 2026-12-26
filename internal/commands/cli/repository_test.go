package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/commands/cli"
	"github.com/skarm/scout/internal/repostate"
	"github.com/skarm/scout/report"
)

func repositoryCLI(t *testing.T, want int, args ...string) []byte {
	t.Helper()
	var out, stderr bytes.Buffer
	switch args[0] {
	case "scan", "compare":
		args = append([]string{args[0], "-R"}, args[1:]...)
	case "history":
		args = append([]string{"state"}, args...)
	}
	code := cli.Run(t.Context(), args, &out, &stderr)
	if code != want {
		t.Fatalf("%v: got %d want %d, %s %.250s", args, code, want, stderr.String(), out.String())
	}
	return out.Bytes()
}

func TestRepositoryStateLifecycle(t *testing.T) {
	dir, store := t.TempDir(), t.TempDir()
	candidate, approved := filepath.Join(store, "candidate"), filepath.Join(store, "approved")
	if err := os.Mkdir(filepath.Join(dir, ".vscode"), 0o700); err != nil {
		t.Fatal(err)
	}
	const marker = "PRIVATE_TEST_VALUE_3847"
	cfg := `{"tasks":[{"label":"test","type":"shell","command":"sh ./action.sh","options":{"env":{"TOKEN":"PRIVATE_TEST_VALUE_3847"}},"runOptions":{"runOn":"folderOpen"}}]}`
	if err := os.WriteFile(filepath.Join(dir, ".vscode/tasks.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	action := filepath.Join(dir, "action.sh")
	write := func(v string) {
		t.Helper()
		if err := os.WriteFile(action, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("# first\n")
	for _, format := range []string{"text", "json", "yaml", "markdown", "sarif"} {
		data := repositoryCLI(t, 1, "scan", "--profile", "custom", "--checks", "none", "--coverage", "selected", "--format", format, dir)
		if bytes.Contains(data, []byte(marker)) || !bytes.Contains(data, []byte("folderOpen")) {
			t.Fatalf("%s leaked a value or lost the entry", format)
		}
	}
	base := worktree(t, map[string]string{".vscode/tasks.json": cfg, "action.sh": "# previous\n"})
	for provider, project := range map[string]string{"github": "example/demo", "gitlab": "https://gitlab.example.invalid/group/project"} {
		summary := repositoryCLI(t, 1, "compare", "--profile", "custom", "--checks", "none", "--coverage", "selected",
			"--pr-provider", provider, "--pr-head", project+"@"+strings.Repeat("a", 40), base, dir)
		if bytes.Contains(summary, []byte(marker)) || !bytes.Contains(summary, []byte("dependency_changed")) || !bytes.Contains(summary, []byte("action.sh")) {
			t.Fatalf("%s summary leaked configuration or lost the dependency change", provider)
		}
	}
	scan := make([]string, 0, 16)
	scan = append(scan, "scan", "--profile", "custom", "--checks", "none", "--coverage", "selected", "--project-id", "demo", "--format", "json")
	repositoryCLI(t, 1, append(scan, "--save-candidate", candidate, dir)...)
	data := repositoryCLI(t, 0, "state", "inspect", candidate)
	t.Run("positional separator", func(t *testing.T) {
		t.Chdir(store)
		for _, name := range []string{"-state.json", "--help"} {
			writeOperatorFixture(t, name, data)
			if got := repositoryCLI(t, 0, "state", "inspect", "--", name); !bytes.Equal(got, data) {
				t.Fatalf("unexpected state inspection for %q", name)
			}
		}
		repositoryCLI(t, 2, "state", "inspect", "--", "candidate", "extra")
		repositoryCLI(t, 2, "state", "inspect", "--")
	})
	record, err := repostate.Parse(data)
	if err != nil || record.Approved || bytes.Contains(data, []byte(marker)) {
		t.Fatal(err)
	}
	approve := []string{"state", "approve", "--profile", "custom", "--checks", "none", "--coverage", "selected", "--project-id", "demo", "--candidate", candidate, "--output", approved, "--expected-digest", record.Digest, dir}
	write("# changed\n")
	repositoryCLI(t, 2, approve...)
	write("# first\n")
	// Exercise both lock failures without depending on concurrent scheduling.
	lock := approved + ".lock"
	for _, directory := range []bool{true, false} {
		if directory {
			if err := os.Mkdir(lock, 0o700); err != nil {
				t.Fatal(err)
			}
		} else {
			writeOperatorFixture(t, lock, []byte("occupied"))
		}
		if out := repositoryCLI(t, 2, approve...); len(out) != 0 {
			t.Fatal("published approval while locked")
		}
		if _, err := os.Stat(approved); !os.IsNotExist(err) {
			t.Fatalf("unexpected approval: %v", err)
		}
		if err := os.Remove(lock); err != nil {
			t.Fatalf("lock was not preserved: %v", err)
		}
	}
	repositoryCLI(t, 0, approve...)
	repositoryCLI(t, 2, approve...)
	repositoryCLI(t, 2, append(scan, "--save-candidate", approved, dir)...)
	repositoryCLI(t, 2, append(scan, "--save-candidate", candidate, dir)...)
	check := append(append([]string{}, scan...), "--state", approved, "--history-dir", store, dir)
	repositoryCLI(t, 0, check...)
	// Pass each selector once so these requests reach approval verification.
	for _, tc := range []struct{ project, files string }{
		{"other", "all"}, {"demo", "activation"},
	} {
		mismatch := repositoryCLI(t, 2, "scan", "--profile", "custom", "--checks", "none", "--coverage", "selected",
			"--project-id", tc.project, "--files", tc.files, "--state", approved, "--format", "json", dir)
		var failed report.Document
		if err := json.Unmarshal(mismatch, &failed); err != nil {
			t.Fatalf("%+v: missing state verification report: %v", tc, err)
		}
		if err := failed.Validate(); err != nil || failed.Run.State != report.RunIncomplete ||
			failed.Evaluation.Decision == report.Allow || len(failed.Run.Problems) != 1 ||
			failed.Run.Problems[0].Code != "repository_state_unverified" || len(failed.Run.Targets) != 1 ||
			failed.Run.Targets[0].Analysis.Coverage.CapturedFiles == 0 {
			t.Fatalf("%+v: state mismatch lost analysis evidence or allowed admission: %v", tc, err)
		}
	}
	write("# changed\n")
	var doc report.Document
	if err = json.Unmarshal(repositoryCLI(t, 1, check...), &doc); err != nil || doc.Validate() != nil {
		t.Fatal(err, doc.Validate())
	}
	delta := doc.Run.Targets[0].Analysis.Repository.Changes
	if len(delta.Changes) != 1 || delta.Changes[0].Target != "action.sh" {
		t.Fatal(delta)
	}
	receipts := string(repositoryCLI(t, 0, "history", "--project-id", "demo", "--history-dir", store))
	if strings.Count(receipts, "scout.repository-receipt/v1") != 2 || strings.Contains(receipts, dir) || strings.Contains(receipts, marker) {
		t.Fatal(receipts)
	}
	if err = os.Remove(action); err != nil {
		t.Fatal(err)
	}
	repositoryCLI(t, 2, check...)
}

func TestRepositoryFlagsAndEmptySelection(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte("Hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"full", "activation"} {
		var snapshot, index string
		for _, policy := range []string{"conservative", "selected"} {
			var doc report.Document
			data := repositoryCLI(t, 0, "scan", "--profile", "custom", "--checks", "none", "--files", map[string]string{"full": "all", "activation": "activation"}[scope], "--coverage", policy, "--format", "json", root)
			if err := json.Unmarshal(data, &doc); err != nil || doc.Validate() != nil {
				t.Fatal(err)
			}
			a := doc.Run.Targets[0].Analysis
			if policy == "selected" && (snapshot != a.Artifact.SnapshotSHA256 || index != a.Repository.IndexSHA256) {
				t.Fatal("policy changed selection")
			}
			snapshot, index = a.Artifact.SnapshotSHA256, a.Repository.IndexSHA256
			if a.Repository.Scope != scope || !a.Repository.Enumerated || (scope == "activation") != (len(a.Artifact.Files) == 0) {
				t.Fatal(a.Repository)
			}
		}
	}
	for _, args := range [][]string{{"--coverage", "activation"}, {"--files", "selected"}, {"--approved-sha256", "abc"}, {"--allow-download"}, {"--state", "missing"}, {"--output", filepath.Join(root, "report")}} {
		repositoryCLI(t, 2, append(append([]string{"scan", "--profile", "custom", "--checks", "none"}, args...), root)...)
	}
}

func TestRepositoryImplicitFileLimits(t *testing.T) {
	tree := worktree(t, map[string]string{"a.txt": "ordinary"})
	for _, tc := range []struct {
		config string
		flags  []string
		code   int
	}{
		{"", []string{"--max-entries", "8192"}, 0},
		{`{"per_target_entries":8192,"entries":8192}`, nil, 0},
		{`{"per_target_files":12000}`, []string{"--max-entries", "8192"}, 2},
		{`{"files":12000}`, []string{"--max-entries", "8192"}, 2},
		{"", []string{"--max-entries", "8192", "--max-files", "9000"}, 2},
	} {
		args := []string{"scan", "--profile", "custom", "--checks", "none", "--coverage", "selected", "--format", "json"}
		if tc.config != "" {
			p := filepath.Join(t.TempDir(), "config.json")
			writeOperatorFixture(t, p, []byte(`{"limits":`+tc.config+`}`))
			args = append(args, "--config", p)
		}
		raw := repositoryCLI(t, tc.code, append(append(args, tc.flags...), tree)...)
		if tc.code == 0 {
			var d report.Document
			if json.Unmarshal(raw, &d) != nil || d.Validate() != nil {
				t.Fatal("invalid budget report")
			}
			l := d.Run.Plan.Limits
			if l.Capture.MaxFiles != 8192 || l.MaxCaptureFiles != 8192 {
				t.Fatal(l)
			}
		}
	}
}

func TestRepositoryHistoryRejectsInvalidReceipts(t *testing.T) {
	dir := t.TempDir()
	id := strings.Repeat("a", 32)
	args := []string{"history", "--project-id", "demo", "--history-dir", dir}
	path := filepath.Join(dir, id+".receipt.json")
	valid := `{"schema":"scout.repository-receipt/v1","adapter":"static-worktree/1","project":"demo","id":"` + id + `","finished":"2026-01-01T00:00:00Z","state":"complete","decision":"allow"}`
	writeOperatorFixture(t, path, []byte(valid))
	if !bytes.Contains(repositoryCLI(t, 0, args...), []byte(id)) {
		t.Fatal("valid receipt missing")
	}
	for _, data := range []string{
		"{",
		strings.Replace(valid, `"adapter":"static-worktree/1",`, "", 1),
		strings.Replace(valid, report.RepositoryAdapter, "unknown", 1),
		strings.Replace(valid, id, strings.Repeat("b", 32), 1),
		strings.Replace(valid, "complete", "incomplete", 1),
		strings.Replace(valid, "allow", "unknown", 1),
		strings.Replace(valid, "00Z", "00+24:00", 1),
		strings.Replace(valid, "00Z", "00+00:60", 1),
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := repositoryCLI(t, 2, args...); len(got) != 0 {
			t.Fatal("published partial history")
		}
	}
}
