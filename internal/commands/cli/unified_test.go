package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/scout/internal/commands/cli"
	"github.com/skarm/scout/internal/distribution/repopack"
)

func unifiedCLI(t *testing.T, want int, args ...string) []byte {
	t.Helper()
	var out, diag bytes.Buffer
	if code := cli.Run(t.Context(), args, &out, &diag); code != want {
		t.Fatalf("%v returned %d, want %d: %.300s", args, code, want, diag.String())
	}
	return out.Bytes()
}

func TestRepositoryUnifiedCLI(t *testing.T) {
	tree := worktree(t, map[string]string{"note.txt": "example"})
	opts := []string{"-p", "custom", "--checks", "none", "-f", "json", "--coverage", "selected"}
	for _, cmd := range []string{"scan", "compare"} {
		args := append([]string{cmd}, opts...)
		if cmd == "compare" {
			args = append(args, "--changes", "activation")
		}
		args = append(args, tree)
		if cmd == "compare" {
			args = append(args, tree)
		}
		want := unifiedCLI(t, 0, append([]string{cmd, "-RA"}, args[1:]...)...)
		for _, mode := range [][]string{{"-RA"}, {"--repo", "--files=activation"}, {"-A", "-R"}} {
			next := append([]string{cmd}, mode...)
			if got := unifiedCLI(t, 0, append(next, args[1:]...)...); !bytes.Equal(got, want) {
				t.Fatal("different reports", cmd, mode)
			}
		}
	}
	dir := t.TempDir()
	dest, md := filepath.Join(dir, "x.json"), filepath.Join(dir, "x.md")
	unifiedCLI(t, 0, "scan", "-R", "-p", "custom", "--checks", "none", "--coverage", "selected", "--pretty", "-f", "auto", "-o", dest, "-r", md, tree)
	data, err := os.ReadFile(dest)
	if err != nil || !json.Valid(data) || !bytes.Contains(data, []byte("\n  \"")) {
		t.Fatal(err, string(data[:min(len(data), 80)]))
	}
	if info, err := os.Stat(md); err != nil || info.Size() == 0 {
		t.Fatal("no Markdown output")
	}
}

func TestRepositoryUnifiedSettings(t *testing.T) {
	root := filepath.Join(t.TempDir(), "not-read")
	var cfg map[string]any
	raw := unifiedCLI(t, 0, "scan", "--show-config", "--max-files", "50_000", "--max-size", "128MiB", "--max-file-size=1MB", "-R", root)
	if json.Unmarshal(raw, &cfg) != nil || cfg["max_files"] != 50000.0 || cfg["per_target_entries"] != 100000.0 || cfg["max_size"] != 134217728.0 || cfg["per_target_size"] != 134217728.0 || cfg["max_file_size"] != 1000000.0 {
		t.Fatal(string(raw))
	}
	path := filepath.Join(t.TempDir(), "operator.json")
	writeOperatorFixture(t, path, []byte(`{"limits":{"files":100,"per_target_size":33554432}}`))
	raw = unifiedCLI(t, 0, "scan", "-R", "--show-config", "-c", path, "--max-files", "200", "--max-size", "64MiB", root)
	if json.Unmarshal(raw, &cfg) != nil || !bytes.Contains(raw, []byte(`"max_files":"config"`)) || cfg["max_files"] != 100.0 || cfg["per_target_size"] != 33554432.0 {
		t.Fatal(string(raw))
	}
	raw = unifiedCLI(t, 0, "scan", "-R", "--show-config", "-c", path, "--max-files", "50", root)
	if json.Unmarshal(raw, &cfg) != nil || cfg["max_files"] != 50.0 {
		t.Fatal(string(raw))
	}
	for _, args := range [][]string{{"-R", "--max-size", "9223372036854775807GiB"}, {"--files", "activation"}, {"-R", "--files", "invalid"}, {"-R", "-p", "custom", "--profile", "standard"}, {"-R", "--repo"}, {"-R", "--changes", "all"}, {"-R", "--policy", "missing"}, {"-R", "--max-file-size", "-1KiB"}} {
		unifiedCLI(t, 2, append(append([]string{"scan", "--show-config"}, args...), root)...)
	}
	raw = unifiedCLI(t, 0, "scan", "--show-config", "--", "-R")
	if bytes.Contains(raw, []byte(`"files"`)) {
		t.Fatal("positional path switched mode")
	}
	sample := filepath.Join(t.TempDir(), "sample.json")
	writeOperatorFixture(t, sample, unifiedCLI(t, 0, "config", "init"))
	unifiedCLI(t, 0, "config", "show", "-c", sample)
	if !json.Valid(unifiedCLI(t, 0, "config", "show", "--defaults")) {
		t.Fatal("missing defaults")
	}
	for _, topic := range []string{"limits", "output", "security", "repository", "extraction", "examples", "--max-files"} {
		if len(unifiedCLI(t, 0, "help", "scan", topic)) == 0 {
			t.Fatal(topic)
		}
	}
}

func TestRepositoryUnifiedPolicy(t *testing.T) {
	now := time.Now().Unix()
	pins := signedRepositoryPack(t, t.TempDir(), repopack.Pack{Schema: "scout.repository-pack/v1", Publisher: "test", Version: 1, Published: now - 10, Expires: now + 3600, Indicators: []repopack.Indicator{}})
	file := filepath.Join(t.TempDir(), "config.json")
	writeOperatorFixture(t, file, fmt.Appendf(nil, `{"repository_policies":{"team":{"pack":%q,"key":%q,"publisher":"test","version":1,"sha256":%q}}}`, pins[1], pins[3], pins[9]))
	tree := worktree(t, map[string]string{"README.md": "sample"})
	args := []string{"scan", "-R", "-p", "custom", "--checks", "none", "--coverage", "selected", "-f", "json"}
	want := unifiedCLI(t, 0, append(append(args, pins...), tree)...)
	got := unifiedCLI(t, 0, append(args, "-c", file, "--policy", "team", tree)...)
	if !bytes.Equal(got, want) {
		t.Fatal("named policy changed report")
	}
	unifiedCLI(t, 2, append(args, "-c", file, "--policy", "team", "--pack", pins[1], tree)...)
	inspect := append([]string{"pack", "inspect"}, pins[2:]...)
	inspected := unifiedCLI(t, 0, append(inspect, "--", pins[1])...)
	var pack repopack.Pack
	if err := json.Unmarshal(inspected, &pack); err != nil || pack.Publisher != "test" || pack.Version != 1 {
		t.Fatalf("unexpected inspected package: %s", inspected)
	}
}

func TestRepositoryUnifiedValidation(t *testing.T) {
	root := t.TempDir()
	for _, flags := range [][]string{{"--profile", "wrong"}, {"--coverage", "wrong"}, {"--fail-on", "wrong"}, {"-w", "0"}, {"--max-size", "1GiB"}, {"--files", "activation", "--files", "all"}, {"--max-files", "1", "--max-files", "2"}} {
		t.Run(flags[0], func(t *testing.T) {
			unifiedCLI(t, 2, append(append([]string{"scan", "-R", "--show-config"}, flags...), root)...)
		})
	}
	raw := unifiedCLI(t, 0, "scan", "-R", "--show-config", "--max-file-size", "1_024B", root)
	if !bytes.Contains(raw, []byte(`"max_file_size":1024`)) {
		t.Fatal(string(raw))
	}
	unifiedCLI(t, 2, "help", "scan", "--changes")
	if !bytes.Contains(unifiedCLI(t, 0, "help", "compare", "--changes"), []byte("all|activation")) {
		t.Fatal("missing comparison modes")
	}
	if !bytes.Contains(unifiedCLI(t, 0, "help", "scan", "limits"), []byte("--max-file-size")) {
		t.Fatal("missing size options")
	}
}

func TestScanRequiresReadableExtraRules(t *testing.T) {
	root := t.TempDir()
	var out, diag bytes.Buffer
	args := []string{"scan", "--yara", filepath.Join(t.TempDir(), "missing.yar"), root}
	if code := cli.Run(t.Context(), args, &out, &diag); code != 2 || out.Len() != 0 || !bytes.Contains(diag.Bytes(), []byte("cannot read extra rules")) {
		t.Fatalf("code=%d stdout=%d stderr=%.150s", code, out.Len(), diag.String())
	}
}

func TestImplicitTargetBudgetsRespectExplicitBounds(t *testing.T) {
	for _, tc := range []struct {
		name, limits, field string
		flags               []string
		want                float64
	}{
		{"bytes", `{"size":8388608,"per_target_size":1048576}`, "max_file_size", []string{"--max-size", "8MiB", "--per-target-size", "1MiB"}, 1048576},
		{"files", `{"files":100,"per_target_entries":20}`, "per_target_files", []string{"--max-files", "100", "--per-target-entries", "20"}, 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "operator.json")
			writeOperatorFixture(t, path, []byte(`{"limits":`+tc.limits+`}`))
			for _, args := range [][]string{tc.flags, {"-c", path}} {
				raw := unifiedCLI(t, 0, append([]string{"config", "show"}, args...)...)
				var cfg map[string]any
				if json.Unmarshal(raw, &cfg) != nil || cfg[tc.field] != tc.want {
					t.Fatalf("%v: expected %s=%v, got %s", args, tc.field, tc.want, raw)
				}
			}
		})
	}
	unifiedCLI(t, 2, "config", "show", "--max-files", "100", "--per-target-entries", "20", "--per-target-files", "21")
	unifiedCLI(t, 2, "config", "show", "--max-size", "8MiB", "--per-target-size", "1MiB", "--max-file-size", "2MiB")
}
