package ingest_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/capture/ingest"
	"github.com/skarm/scout/report"
)

func TestRepositoryCancellationDuringFinalSelection(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "AGENTS.md"), []byte("instructions"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{report.RepositoryScopeActivation, report.RepositoryScopeFull} {
		ctx, cancel := context.WithCancel(t.Context())
		r := &report.Repository{Scope: scope}
		snap, err := ingest.ReadRepository(ctx, root, report.DefaultCaptureLimits(), r, func(artifact.File, []string) []string {
			cancel()
			return nil
		})
		cancel()
		if !errors.Is(err, context.Canceled) || snap.Complete() || !r.Enumerated || len(snap.Files()) != 1 {
			t.Errorf("%s: snapshot=%+v enumerated=%v err=%v", scope, snap.Metadata(), r.Enumerated, err)
		}
	}
}

func TestRepositorySelectionUsesOnlyIndexedFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".git", "sub/.git", "AGENTS.md", "note.txt", "sub/ref.txt"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, scope := range []string{"activation", "full"} {
		r := &report.Repository{Scope: scope}
		snap, err := ingest.ReadRepository(t.Context(), root, report.DefaultCaptureLimits(), r, func(f artifact.File, index []string) []string {
			if !slices.Equal(index, []string{"AGENTS.md", "note.txt", "sub/ref.txt"}) {
				t.Fatalf("index %q", index)
			}
			return []string{"sub/ref.txt", "sub/ref.txt", ".git", "../outside", "missing"}
		})
		if err != nil || !snap.Complete() || !r.Enumerated || r.GitExcluded != 2 || !slices.Equal(r.Worktrees, []string{"sub"}) {
			t.Fatalf("%s: %+v %v", scope, r, err)
		}
		want := []string{"AGENTS.md", "sub/ref.txt"}
		if scope == "full" {
			want = []string{"AGENTS.md", "note.txt", "sub/ref.txt"}
		}
		files := snap.Files()
		got := make([]string, 0, len(files))
		for _, f := range files {
			got = append(got, f.Metadata().Path)
		}
		if !slices.Equal(got, want) || r.Outside != 3-len(want) {
			t.Fatalf("%s: %q outside=%d", scope, got, r.Outside)
		}
	}
}

func TestRepositoryOversizeRecordsIntegrityOnly(t *testing.T) {
	root := t.TempDir()
	data := []byte("oversized")
	if err := os.WriteFile(filepath.Join(root, "AGENTS.md"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	r := &report.Repository{Scope: "full"}
	limits := report.DefaultCaptureLimits()
	limits.MaxFileBytes = 1
	snap, err := ingest.ReadRepository(t.Context(), root, limits, r, func(artifact.File, []string) []string { t.Fatal("skipped bytes reached selector"); return nil })
	if err != nil || snap.Complete() || len(snap.Files()) != 0 || len(r.Integrity) != 1 || r.Integrity[0].SHA256 != artifact.Hash(data) || r.Integrity[0].Status != "hash_only" {
		t.Fatalf("integrity: %+v %v", r, err)
	}
}
