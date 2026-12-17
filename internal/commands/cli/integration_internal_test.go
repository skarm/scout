//go:build coreonly && clicheck

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/commands/compat"
)

func TestCLIIntegrationCheckSelections(t *testing.T) {
	schema := contractSchema(t, "cli", "#/$defs/checks")
	names := strings.Split(compat.StaticChecks, ",")
	var visit func([]string, bool)
	visit = func(prefix []string, unique bool) {
		if len(prefix) == len(names) {
			return
		}
		for _, name := range names {
			list := append(slices.Clone(prefix), name)
			valid := unique && !slices.Contains(prefix, name)
			value := strings.Join(list, ", ")
			var selection checkSelection
			if (schema.Validate(value) == nil) != valid || (selection.Set(value) == nil) != valid {
				t.Fatalf("checks %q: want valid=%t", value, valid)
			}
			visit(list, valid)
		}
	}
	visit(nil, true)
}

// --show-config exercises the installed parser and compatibility checks without
// starting a scan. Keep omitted options distinct from explicit false.
func TestCLIIntegrationBinaries(t *testing.T) {
	dir := os.Getenv("SCOUT_CLI_BIN_DIR")
	if dir == "" {
		t.Fatal("run make check-cli-full")
	}
	config := contractSchema(t, "config", "")
	for _, bin := range []string{"scout", "scout-core"} {
		data, err := exec.CommandContext(t.Context(), filepath.Join(dir, bin), "config", "init").Output()
		if err != nil {
			t.Fatal(err)
		}
		verifyOperatorExample(t, config, bin, data, true)
	}
	schema := contractSchema(t, "cli", "")
	work := t.TempDir()
	check := func(changes object) {
		opts := object{"profile": "custom", "checks": "none", "show-config": true}
		for key, value := range changes {
			if value != nil {
				opts[key] = value
			}
		}
		args := []string{"scan"}
		for _, key := range slices.Sorted(maps.Keys(opts)) {
			values, ok := opts[key].([]any)
			if !ok {
				values = []any{opts[key]}
			}
			for _, value := range values {
				args = append(args, fmt.Sprintf("--%s=%v", key, value))
			}
		}
		valid := schema.Validate(object{"command": "scan", "options": opts}) == nil
		for _, bin := range []string{"scout", "scout-core"} {
			cmd := exec.CommandContext(t.Context(), filepath.Join(dir, bin), args...)
			cmd.Dir = work
			var diag bytes.Buffer
			cmd.Stderr = &diag
			out, err := cmd.Output()
			if cmd.ProcessState == nil {
				t.Fatal(err)
			}
			code := cmd.ProcessState.ExitCode()
			if valid && (code != 0 || !json.Valid(out)) || !valid && (code != 2 || len(out) != 0) {
				t.Errorf("%s %v: schema valid=%t, exit=%d, stdout=%d bytes, stderr %.240s", bin, args, valid, code, len(out), diag.String())
			}
		}
	}
	states := []any{nil, true, false}
	for _, a := range states {
		for _, stdin := range []any{nil, "input.md", "input.txt"} {
			for _, exclude := range []any{nil, []any{"a"}, []any{"a", "b"}} {
				check(object{"environment": a, "stdin": stdin, "exclude": exclude})
			}
		}
		for _, git := range states {
			for _, follow := range states {
				opts := object{"allow-download": a, "git": git, "follow-external": follow}
				// The empty invocation is already covered by the environment matrix.
				if a != nil || git != nil || follow != nil {
					check(opts)
				}
				opts["external-depth"] = 1
				check(opts)
			}
		}
	}
	for _, value := range []string{"none,none", "python,", "python", "yaml,yaml", "none,yara", "toml, patterns", "python,yara,toml,yaml,patterns", "yara,python", "missing", ""} {
		check(object{"checks": value})
	}
	for _, opts := range []object{{"output": "test.json"}, {"format": "markdown"}, {"format": "json"}, {"report": []any{"test.json"}}, {"format": "sarif"}} {
		check(opts)
	}
}
