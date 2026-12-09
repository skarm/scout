//go:build darwin || linux

package fetch //nolint:testpackage // Checks the limits inherited from the private launcher.

import (
	"bytes"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestGitFetchAppliesChildLimitsAndPreservesArguments(t *testing.T) {
	const (
		argument = "argument with spaces"
		probe    = `printf '%s\n' "$1"; ulimit -H -t; ulimit -H -f; if [ "$2" = linux ]; then ulimit -H -v; fi`
	)

	command := exec.CommandContext(t.Context(), "/bin/sh", "-c", probe, "probe", argument, runtime.GOOS)
	var output bytes.Buffer
	command.Stdout = &output
	options := Options{MaxBytes: 1024, Timeout: 2 * time.Second}
	if err := runGitFetch(command, options); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	want := []int{2, 2052}
	if runtime.GOOS == "linux" {
		want = append(want, gitProcessMemory/1024)
	}
	if len(lines) != 1+len(want) || lines[0] != argument {
		t.Fatalf("unexpected probe result: %q", lines)
	}
	for i, limit := range want {
		got, err := strconv.Atoi(lines[i+1])
		if err != nil || got > limit {
			t.Errorf("child limit %d should be at most %d, got %q", i, limit, lines[i+1])
		}
	}
}
