//go:build unix

package rootfs_test

import (
	"testing"

	"github.com/skarm/scout/internal/capture/rootfs"
)

func TestCleanTargetKeepsParentTraversals(t *testing.T) {
	for input, want := range map[string]string{
		"":                 ".",
		"./":               ".",
		"/./":              "/",
		"alias/.":          "alias",
		"./alias//../file": "alias/../file",
		"/root/alias/../":  "/root/alias/..",
	} {
		if got := rootfs.CleanTarget(input); got != want {
			t.Errorf("CleanTarget(%q) = %q, want %q", input, got, want)
		}
	}
}
