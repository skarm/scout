//go:build linux || darwin

package rootfs_test

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/skarm/scout/internal/capture/rootfs"
)

func TestRootRejectsLinksAtEveryComponent(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "note"), []byte("captured"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub", filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	root, err := rootfs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, path := range []string{"alias", "alias/note", "../note", "/note", `sub\note`} {
		if f, err := root.Open(path); err == nil {
			f.Close()
			t.Errorf("opened %q", path)
		}
	}
	f, err := root.Open("sub/note")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil || string(data) != "captured" {
		t.Fatalf("read regular file: %q, %v", data, err)
	}
}
