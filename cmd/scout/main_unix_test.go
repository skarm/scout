//go:build unix

package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestClosedStdoutPublishesIndependentReport(t *testing.T) {
	if os.Getenv("SCOUT_TEST_CLOSED_STDOUT") == "1" {
		os.Args = []string{"scout", "scan", "--profile", "custom", "--checks", "none", "--coverage", "selected", "-f", "json", "-r", "extra.json", "notes.txt"}
		main()
		return
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("example"), 0o600); err != nil {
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
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestClosedStdoutPublishesIndependentReport$")
	cmd.Env = append(os.Environ(), "SCOUT_TEST_CLOSED_STDOUT=1")
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, writer, os.Stderr
	var exit *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Fatalf("expected output error exit 2, got %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "extra.json"))
	if err != nil || !json.Valid(data) {
		t.Fatalf("independent JSON report not published: %v", err)
	}
}
