//go:build darwin || linux

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSelectedFolderResolvesPhysicalParent(t *testing.T) {
	base := t.TempDir()
	child := filepath.Join(base, "actual", "child")
	if err := os.MkdirAll(child, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "alias")
	if err := os.Symlink(child, link); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(filepath.Dir(child))
	if err != nil {
		t.Fatal(err)
	}
	name, before, err := selectedFolder(link + "/..")
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(want)
	if err != nil || name != want || !os.SameFile(info, before) {
		t.Fatalf("selected %q, want %q: %v", name, want, err)
	}
	if _, _, err := selectedFolder(link + "/."); err == nil {
		t.Fatal("accepted final symlink")
	}
}
