package cli

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestDiscoveryReplayPreservesParentAfterLink(t *testing.T) {
	if filepath.Separator != '/' {
		t.Skip("Unix parent traversal")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	for _, base := range []string{"original", "changed"} {
		for _, name := range []string{"child", "home/project/.codex"} {
			if err := os.MkdirAll(filepath.Join(base, name), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(base, "home/project/.codex/config.toml"), []byte("model = \"example\""), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("original/child", "link"); err != nil {
		t.Skip(err)
	}
	a, err := parseDiscoveryArguments([]string{
		"--agent", "codex", "--system=false", "--home", "./link/../home/",
		"--project", "link/../home/project/", "--include-path", "link/../home/project/.codex/",
		"--exclude-path", "link/../home/project/missing",
	}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	inventory, bindings, err := completeDiscovery(t.Context(), &a, nil)
	want := filepath.Join(dir, "original/home/project/.codex/config.toml")
	if err != nil || !slices.Equal(inventory.Targets, []string{want}) {
		t.Fatalf("initial targets %v, %v", inventory.Targets, err)
	}
	if len(bindings) < 2 || bindings[1].ProjectBoundary != filepath.Join(dir, "original/home") {
		t.Fatalf("relative home did not stop ancestor traversal: %+v", bindings)
	}
	args, err := savedDiscoveryArguments(a)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	replay, err := restoreDiscovery(args)
	if err != nil {
		t.Fatal(err)
	}
	if replay.options.Home != dir+"/link/../home" {
		t.Fatalf("saved home %q", replay.options.Home)
	}
	restored, _, err := completeDiscovery(t.Context(), &replay, bindings)
	if err != nil || !slices.Equal(restored.Targets, inventory.Targets) {
		t.Fatalf("replayed targets %v, %v", restored.Targets, err)
	}
	alias := filepath.Join(dir, "link")
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("changed/child", alias); err != nil {
		t.Fatal(err)
	}
	if _, _, err := completeDiscovery(t.Context(), &replay, bindings); err == nil {
		t.Fatal("replayed discovery accepted a different parent")
	}
}
