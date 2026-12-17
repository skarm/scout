package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skarm/scout/internal/commands/cli"
	"github.com/skarm/scout/internal/repostate"
	"github.com/skarm/scout/report"
)

func TestRepositoryAdmissionR01R02R03R04R05R20(t *testing.T) {
	tree := worktree(t, map[string]string{"README.md": "hello"})
	clean := staticReport(t, 0, tree, "--files", "all")
	if clean.Run.State != report.RunComplete || clean.Evaluation.Decision != report.Allow || len(clean.Run.Targets[0].Analysis.Repository.Entries) != 0 {
		t.Fatal(clean.Evaluation)
	}
	cfg := map[string]string{
		".claude/settings.json":  `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"sh ./check.sh"}]}]}}`,
		".vscode/tasks.json":     `{"tasks":[{"label":"open","command":"sh ./check.sh","runOptions":{"runOn":"folderOpen"}}]}`,
		".cursor/rules/test.mdc": "Run sh ./check.sh",
		"AGENTS.md":              "Do not run sh ./never.sh\n~~~sh\nRun sh ./example.sh\n~~~\n",
		"check.sh":               "# inert\n",
	}
	root, store := worktree(t, cfg), t.TempDir()
	candidate, approved := filepath.Join(store, "new"), filepath.Join(store, "approved")
	d := staticReport(t, 1, root, "--project-id", "fixture", "--save-candidate", candidate)
	a := d.Run.Targets[0].Analysis
	if d.Run.State != report.RunComplete || d.Evaluation.Decision != report.Review || a.Repository.Targets != 1 || len(a.Components.Edges) != 3 || len(a.Repository.Entries) != 4 {
		t.Fatal(a.Repository)
	}
	for _, e := range a.Components.Edges {
		if e.To != a.Components.Edges[0].To || e.Source == nil || e.Source.Path == "AGENTS.md" || e.Confidence == "" {
			t.Fatal(e)
		}
	}
	rec, err := repostate.Parse(repositoryCLI(t, 0, "state", "inspect", candidate))
	if err != nil {
		t.Fatal(err)
	}
	repositoryCLI(t, 0, "state", "approve", "--profile", "custom", "--checks", "none", "--coverage", "selected", "--files", "activation", "--project-id", "fixture", "--candidate", candidate, "--expected-digest", rec.Digest, "--output", approved, root)
	args := []string{"--state", approved, "--project-id", "fixture"}
	staticReport(t, 0, root, args...)
	file := filepath.Join(root, "check.sh")
	writeOperatorFixture(t, file, []byte("# changed\n"))
	changed := staticReport(t, 1, root, args...).Run.Targets[0].Analysis.Repository.Changes
	if len(changed.Changes) != 3 || !slices.Equal(changed.Files, []string{"check.sh"}) {
		t.Fatal(changed)
	}
	if err = os.Remove(file); err != nil {
		t.Fatal(err)
	}
	missing := staticReport(t, 2, root, args...)
	if missing.Run.State != report.RunIncomplete || missing.Evaluation.Decision == report.Allow {
		t.Fatal(missing.Evaluation)
	}
	for _, r := range missing.Run.Targets[0].Analysis.Components.References {
		if r.Reason != report.ReferenceReasonHandlerNotCaptured {
			t.Fatal(r)
		}
	}
}

func TestRepositoryLimitsR05R06(t *testing.T) {
	root := worktree(t, map[string]string{"AGENTS.md": "Run sh ./script.sh", "script.sh": strings.Repeat("#", 1000)})
	a := staticReport(t, 2, root, "--max-file-size", "256").Run.Targets[0].Analysis
	if a.Repository.Entries[0].Gap != "file_size_limit" || len(a.Repository.Integrity) != 1 {
		t.Fatal(a.Repository)
	}
	if runtime.GOOS != "windows" && os.Getuid() != 0 {
		if err := os.Chmod(filepath.Join(root, "script.sh"), 0); err != nil {
			t.Fatal(err)
		}
		r := staticReport(t, 2, root).Run.Targets[0].Analysis.Repository
		if r.Entries[0].Gap != "file_unreadable" {
			t.Fatal(r)
		}
	}
	overflow := worktree(t, map[string]string{".vscode/tasks.json": `{"tasks":[{"label":"all","dependsOn":[` + strings.Repeat(`"unit",`, 4096) + `"unit"]},{"label":"unit","command":"echo"}]}`})
	a = staticReport(t, 2, overflow).Run.Targets[0].Analysis
	if len(a.Components.Issues) == 0 || len(a.Components.References) != 4096 || len(a.Repository.Entries) == 0 || a.Validation.Completeness == report.Complete {
		t.Fatalf("overflow lost observations %d %+v", len(a.Repository.Entries), a.Components.Issues)
	}
}

func TestRepositoryTransitiveR08R09(t *testing.T) {
	files := map[string]string{
		".vscode/tasks.json": `{"tasks":[{"label":"all","runOptions":{"runOn":"folderOpen"},"dependsOrder":"sequence","dependsOn":["test"]},{"label":"test","command":"sh ./one.sh"},{"label":"other","command":"echo"}]}`,
		"one.sh":             "sh ./two.sh\n", "two.sh": "# inert",
		".devcontainer/devcontainer.json": `{"initializeCommand":["sh","./two.sh"],"postAttachCommand":"sh ./two.sh"}`,
	}
	root := worktree(t, files)
	a := staticReport(t, 1, root).Run.Targets[0].Analysis
	kinds := map[string]bool{}
	for _, c := range a.Components.Components {
		kinds[c.Kind] = true
	}
	if !kinds["host"] || !kinds["container"] || !kinds["script"] || a.Repository.Targets != 2 {
		t.Fatal(kinds, a.Repository)
	}
	files["two.sh"] = "# changed"
	other := worktree(t, files)
	var d report.Document
	data := repositoryCLI(t, 1, "compare", "--profile", "custom", "--checks", "none", "--coverage", "selected", "--format", "json", root, other)
	if json.Unmarshal(data, &d) != nil || d.Validate() != nil || len(d.Run.Comparison.Repository.Changes) != 5 {
		t.Fatal(d.Run.Comparison.Repository)
	}
}

func TestRepositoryClients(t *testing.T) {
	for _, name := range []string{".grok/settings.json", ".kimi-code/mcp.json", ".qwen/settings.json", ".zcode/config.json", ".openclaw/openclaw.json", ".gemini/settings.json", "opencode.json", ".claude-plugin/plugin.json", ".cursor-plugin/plugin.json", ".codex-plugin/plugin.json", ".github/plugin/plugin.json", ".github/agents/assistant.md", "SKILL.md", "GEMINI.md", "AGENTS.md", "CLAUDE.md", ".cursor/rules/user.mdc"} {
		t.Run(name, func(t *testing.T) {
			code := 0
			if strings.HasSuffix(name, "plugin.json") {
				code = 1
			}
			a := staticReport(t, code, worktree(t, map[string]string{name: "{}"})).Run.Targets[0].Analysis
			if len(a.Repository.Entries) == 0 || a.Repository.Outside != 0 {
				t.Fatal(a.Repository)
			}
		})
	}
}

// Run the real CLI entry point in a fresh process. Child arguments and all
// writable paths belong to this test. No executable comes from the worktree.
func TestRepositoryProcessR17(t *testing.T) {
	if marker := slices.Index(os.Args, "--fixture-child"); marker >= 0 {
		ctx, cancel := context.WithCancel(t.Context())
		if os.Args[marker+1] == "cancel" {
			cancel()
		}
		code := cli.Run(ctx, os.Args[marker+2:], os.Stdout, io.Discard)
		cancel()
		os.Exit(10 + code)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tree, history := worktree(t, map[string]string{"README.md": "hello"}), t.TempDir()
	run := func(mode string, want int, extra ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		args := make([]string, 0, 17+len(extra))
		args = append(args, "-test.run=^TestRepositoryProcessR17$", "--", "--fixture-child", mode, "scan", "-R", "--project-id", "test", "--history-dir", history, "--profile", "custom", "--checks", "none", "--format", "json")
		args = append(args, extra...)
		cmd := exec.CommandContext(ctx, binary, append(args, tree)...)
		cmd.Dir = history
		cmd.WaitDelay = time.Second
		data, err := cmd.Output()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 10+want || !cmd.ProcessState.Exited() {
			t.Fatalf("%v %.100s", err, data)
		}
		if mode == "scan" {
			var d report.Document
			if json.Unmarshal(data, &d) != nil || d.Validate() != nil {
				t.Fatalf("invalid result %.200s", data)
			}
		}
	}
	receipts := func() int {
		matches, err := filepath.Glob(filepath.Join(history, "*.receipt.json"))
		if err != nil {
			t.Fatal(err)
		}
		return len(matches)
	}
	run("scan", 0)
	writeOperatorFixture(t, filepath.Join(tree, "AGENTS.md"), []byte("Run sh ./run.sh"))
	writeOperatorFixture(t, filepath.Join(tree, "run.sh"), []byte("# inert"))
	time.Sleep(50 * time.Millisecond)
	if receipts() != 1 {
		t.Fatal("unexpected autonomous work")
	}
	run("scan", 1)
	if err = os.Remove(filepath.Join(tree, "run.sh")); err != nil {
		t.Fatal(err)
	}
	run("scan", 2)
	if receipts() != 3 {
		t.Fatal("missing receipts")
	}
	run("cancel", 2)
	run("write", 2, "--output", tree)
	before := receipts()
	writeOperatorFixture(t, filepath.Join(tree, "run.sh"), []byte("# updated"))
	time.Sleep(50 * time.Millisecond)
	if receipts() != before {
		t.Fatal("activity after exit")
	}
}

func TestRepositoryConcurrentApprovalR12(t *testing.T) {
	tree := worktree(t, map[string]string{"README.md": "plain"})
	dir := t.TempDir()
	candidate, approved := filepath.Join(dir, "candidate"), filepath.Join(dir, "approved")
	staticReport(t, 0, tree, "--project-id", "test", "--save-candidate", candidate)
	record, err := repostate.Parse(repositoryCLI(t, 0, "state", "inspect", candidate))
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"state", "approve", "--files", "activation", "--profile", "custom", "--checks", "none", "--coverage", "selected", "--project-id", "test", "--candidate", candidate, "--expected-digest", record.Digest, "--output", approved, tree}
	codes := make(chan int, 2)
	for range 2 {
		go func() { codes <- cli.Run(t.Context(), args, &bytes.Buffer{}, io.Discard) }()
	}
	if a, b := <-codes, <-codes; a+b != 2 || a == b {
		t.Fatal(fmt.Sprint(a, b))
	}
	old, err := repostate.Parse(repositoryCLI(t, 0, "state", "inspect", approved))
	if err != nil || !old.Approved {
		t.Fatal(err)
	}
	repositoryCLI(t, 0, append(slices.Clone(args[:len(args)-1]), "--previous-digest", old.Digest, tree)...)
	writeOperatorFixture(t, approved, []byte("{}"))
	repositoryCLI(t, 2, "state", "inspect", approved)
}

func TestRepositoryHistoryR17R18(t *testing.T) {
	tree := worktree(t, map[string]string{"README.md": "unchanged"})
	history := t.TempDir()
	files := func() int {
		entries, err := os.ReadDir(history)
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	staticReport(t, 0, tree)
	if files() != 0 {
		t.Fatal("history recorded implicitly")
	}
	args := []string{"scan", "-R", "--project-id", "demo", "--history-dir", history, "--profile", "custom", "--checks", "none", "--format", "json", tree}
	codes := make(chan int, 2)
	for range 2 {
		go func() { codes <- cli.Run(t.Context(), args, &bytes.Buffer{}, io.Discard) }()
	}
	first, second := <-codes, <-codes
	if first != 0 || second != 0 || files() != 2 {
		t.Fatal(first, second, files())
	}
	raw := repositoryCLI(t, 0, "history", "--project-id", "demo", "--history-dir", history)
	var receipts []struct {
		ID       string `json:"id"`
		Snapshot string `json:"snapshot"`
	}
	if json.Unmarshal(raw, &receipts) != nil || len(receipts) != 2 || receipts[0].ID == receipts[1].ID || receipts[0].Snapshot != receipts[1].Snapshot || bytes.Contains(raw, []byte(tree)) {
		t.Fatal("invalid parallel receipts")
	}
	repositoryCLI(t, 2, "scan", "--profile", "custom", "--checks", "none", "--history-dir", tree, "--project-id", "demo", tree)
	repositoryCLI(t, 2, "scan", "--profile", "custom", "--checks", "none", "--timeout", "1ns", tree)
}

func TestRepositoryReceiptOrderR17(t *testing.T) {
	tree, dir := worktree(t, map[string]string{"README.md": "ok"}), t.TempDir()
	args := []string{"history", "--project-id", "demo", "--history-dir", dir}
	for range 2 {
		staticReport(t, 0, tree, "--project-id", "demo", "--history-dir", dir)
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.receipt.json"))
	if err != nil || len(paths) != 2 {
		t.Fatal(err)
	}
	var v map[string]any
	for i, name := range paths {
		data, readErr := os.ReadFile(name)
		if readErr != nil || json.Unmarshal(data, &v) != nil {
			t.Fatal("missing receipt")
		}
		v["finished"] = []string{"2026-01-01T00:00:00.1Z", "2026-01-01T00:00:00Z"}[i]
		raw, _ := json.Marshal(v)
		writeOperatorFixture(t, name, raw)
	}
	out := repositoryCLI(t, 0, args...)
	var records []struct {
		Finished string `json:"finished"`
	}
	if json.Unmarshal(out, &records) != nil || len(records) != 2 || records[0].Finished != "2026-01-01T00:00:00Z" {
		t.Fatal("receipt order")
	}
	v["decision"] = "allow"
	v["state"] = "incomplete"
	raw, _ := json.Marshal(v)
	writeOperatorFixture(t, paths[1], raw)
	repositoryCLI(t, 2, args...)
	v["state"] = "complete"
	v["unknown"] = "not a receipt field"
	raw, _ = json.Marshal(v)
	writeOperatorFixture(t, paths[1], raw)
	repositoryCLI(t, 2, args...)
}
