//go:build unix

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReleaseUsesSelectedDirectoriesAfterSymlinkTraversal(t *testing.T) {
	for _, side := range []string{"candidates", "output"} {
		t.Run(side, func(t *testing.T) {
			candidates, output := fixture(t)
			actual := filepath.Dir(output)
			child := filepath.Join(actual, "child")
			if err := os.Mkdir(child, 0o700); err != nil {
				t.Fatal(err)
			}
			other := t.TempDir()
			alias := filepath.Join(other, "alias")
			if err := os.Symlink(child, alias); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			existing := filepath.Join(other, "release", "SHA256SUMS")
			writeFixture(t, existing, "preserve")

			selected := output
			if side == "candidates" {
				candidates = alias + "/../candidates"
			} else {
				selected = alias + "/../release"
			}

			err := packageRelease("v1", candidates, selected, false)
			if data, readErr := os.ReadFile(existing); readErr != nil || string(data) != "preserve" {
				t.Errorf("unselected checksum file changed: %q, %v", data, readErr)
			}
			if err != nil {
				t.Fatal(err)
			}
			checkTar(t, filepath.Join(output, "scout-v1-linux-amd64.tar.gz"))
			if err := packageRelease("v1", candidates, selected, false); !errors.Is(err, os.ErrExist) {
				t.Fatalf("existing release was not refused: %v", err)
			}
		})
	}
}
