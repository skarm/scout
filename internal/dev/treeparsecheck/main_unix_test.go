//go:build unix

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestSelectedPathsFollowParentLinksBeforeTraversal(t *testing.T) {
	selected, other := t.TempDir(), t.TempDir()
	child := filepath.Join(selected, "child")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(other, "alias")
	if err := os.Symlink(child, alias); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(selected, "source.c"), []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("source.c", filepath.Join(selected, "adapter.c")); err != nil {
		t.Fatal(err)
	}
	opts, err := parseOptions([]string{"--sanitizer", "none", "--adapter", alias + "/../adapter.c", "--output", alias + "/../new/check"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(opts.adapter); err != nil || string(data) != "fixture" {
		t.Errorf("selected adapter link: %q, %v", data, err)
	}
	build, err := objectDirectory(opts.output)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(build, "0.o"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(selected, "new", "check-objects", "0.o")); err != nil {
		t.Errorf("missing selected object: %v", err)
	}
	if _, err := os.Stat(filepath.Join(other, "new")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("unexpected directory in unselected parent: %v", err)
	}
}
