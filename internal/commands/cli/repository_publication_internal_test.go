package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

type competingWriterContext struct {
	context.Context
	onRender func()
}

func (c *competingWriterContext) Err() error {
	// Both publication paths check cancellation after rendering the sibling.
	if c.onRender != nil {
		c.onRender()
	}
	return c.Context.Err()
}

func TestNewRepositoryFilePreservesConcurrentWriter(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "candidate")
	ctx := &competingWriterContext{Context: t.Context()}
	ctx.onRender = func() {
		if files, err := filepath.Glob(filepath.Join(dir, ".scout-report-*")); err != nil || len(files) == 0 {
			return
		}
		ctx.onRender = nil
		if err := os.WriteFile(dest, []byte("other"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	err := writeNewRepositoryFile(ctx, dest, nil, []byte("candidate"))
	got, readErr := os.ReadFile(dest)
	if err == nil || readErr != nil || string(got) != "other" {
		t.Fatalf("publish error %v, destination %q, read error %v", err, got, readErr)
	}
}
