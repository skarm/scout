//go:build linux || darwin || freebsd

package cli_test

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/skarm/scout/internal/commands/cli"
)

func TestRepositoryHistoryResolvesSymlinkBeforeParent(t *testing.T) {
	tree := worktree(t, map[string]string{"README.md": "ok"})
	base := t.TempDir()
	history := filepath.Join(base, "private")
	child := filepath.Join(history, "child")
	if err := os.MkdirAll(child, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(child, link); err != nil {
		t.Fatal(err)
	}
	path := link + "/.."
	repositoryCLI(t, 0, "scan", "--project-id", "demo", "--history-dir", path, "--profile", "custom", "--checks", "none", "--format", "json", tree)
	read := func(dir string) []byte {
		return repositoryCLI(t, 0, "history", "--project-id", "demo", "--history-dir", dir)
	}
	raw := read(history)
	var receipts []struct{ ID string }
	if err := json.Unmarshal(raw, &receipts); err != nil || len(receipts) != 1 || receipts[0].ID == "" {
		t.Fatalf("missing receipt in selected directory: %.200s, %v", raw, err)
	}
	if !bytes.Equal(raw, read(path)) {
		t.Fatal("history through link/.. differs from the selected directory")
	}
	if got := read(base); string(bytes.TrimSpace(got)) != "[]" {
		t.Fatalf("unexpected receipt in parent directory: %.200s", got)
	}
}

func TestRepositoryHistoryRejectsFIFOWithoutWriter(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "history")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		done <- cli.Run(t.Context(), []string{"state", "history", "--project-id", "demo", "--history-dir", fifo}, io.Discard, io.Discard)
	}()
	const timeout = 2 * time.Second
	select {
	case code := <-done:
		if code != 2 {
			t.Fatalf("history accepted a FIFO, exit %d", code)
		}
	case <-time.After(timeout):
		// Unblock a regressed reader before leaving the test.
		writer, err := os.OpenFile(fifo, os.O_RDWR|unix.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		select {
		case <-done:
			t.Fatal("history waited for a FIFO writer")
		case <-time.After(timeout):
			t.Fatal("history did not return after opening a FIFO writer")
		}
	}
}
