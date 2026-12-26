//go:build unix

package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/skarm/scout/report"
)

func TestClosedOutputExitCode(t *testing.T) {
	if os.Getenv("SCOUT_GO_API_PIPE_TEST") == "1" {
		os.Args = []string{"go-api", "-core", "note.txt"}
		main()
		return
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "note.txt"), []byte("example"), 0o600); err != nil {
		t.Fatal(err)
	}
	command := func() *exec.Cmd {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestClosedOutputExitCode$")
		cmd.Env = append(os.Environ(), "SCOUT_GO_API_PIPE_TEST=1")
		cmd.Dir = dir
		return cmd
	}

	// A usage or setup error would also exit with 2, before reaching stdout.
	var exit *exec.ExitError
	data, err := command().Output()
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 1) {
		t.Fatalf("open stdout: %v", err)
	}
	var document report.Document
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	if err := document.Validate(); err != nil {
		t.Fatal(err)
	}

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}

	child := command()
	child.Stdout = writer
	if err := child.Run(); !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Fatalf("closed stdout should produce exit code 2, got %v", err)
	}
}
