package envcompare_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/scout"
	"github.com/skarm/scout/internal/capture/envsnapshot"
	"github.com/skarm/scout/internal/envcompare"
	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"
)

func TestComparisonBindsMaterializedBytesToSnapshot(t *testing.T) {
	t.Parallel()
	source := t.TempDir()
	path := filepath.Join(source, "notes.txt")
	if err := os.WriteFile(path, []byte("captured package"), 0o600); err != nil {
		t.Fatal(err)
	}

	snapshot, err := envsnapshot.Capture(t.Context(), map[string]string{"root": source})
	if err != nil {
		t.Fatal(err)
	}

	paths, err := snapshot.Materialize(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	options := scout.DefaultOptions()
	options.Profile = scout.Custom
	options.Checks = &scout.Checks{}

	scanner, err := scout.New(t.Context(), options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = scanner.Close() })

	gate, err := policy.New(policy.Options{FailAt: report.High, Scope: policy.SelectedScope})
	if err != nil {
		t.Fatal(err)
	}

	input := envcompare.Input{Snapshot: snapshot, Paths: paths}
	config := envcompare.Options{Scan: scout.DefaultCompareOptions()}
	result, err := envcompare.Compare(t.Context(), scanner, gate, input, input, config)
	if err != nil || len(result.Roots) != 1 {
		t.Fatalf("matching inputs rejected: %+v, %v", result, err)
	}

	// Change only the stored payload after materialization. The stale digest,
	// file length and materialized bytes still match the scanner inventory.
	corrupt := input
	corrupt.Snapshot.Roots = slices.Clone(snapshot.Roots)
	corrupt.Snapshot.Roots[0].Entries = slices.Clone(snapshot.Roots[0].Entries)
	corrupt.Snapshot.Roots[0].Entries[0].Data = []byte("modified package")
	if len(corrupt.Snapshot.Roots[0].Entries[0].Data) != len(snapshot.Roots[0].Entries[0].Data) {
		t.Fatal("corrupt fixture must preserve the file length")
	}

	for _, test := range []struct {
		side          string
		before, after envcompare.Input
	}{
		{side: "previous", before: corrupt, after: input},
		{side: "candidate", before: input, after: corrupt},
	} {
		result, err = envcompare.Compare(t.Context(), scanner, gate, test.before, test.after, config)
		if err == nil || !strings.Contains(err.Error(), "invalid "+test.side+" environment snapshot") || result.Schema != "" {
			t.Fatalf("mutated %s snapshot accepted: %+v, %v", test.side, result, err)
		}
	}

	if err := os.WriteFile(filepath.Join(paths["root"], "notes.txt"), []byte("different package"), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err = envcompare.Compare(t.Context(), scanner, gate, input, input, config)
	if err == nil || !strings.Contains(err.Error(), `root "root"`) || result.Schema != "" {
		t.Fatalf("changed materialization accepted: %+v, %v", result, err)
	}

	wrongIDs := envcompare.Input{Snapshot: snapshot, Paths: map[string]string{"other": paths["root"]}}
	if _, err := envcompare.Compare(t.Context(), scanner, gate, input, wrongIDs, config); err == nil {
		t.Fatal("snapshot accepted a path belonging to an unrelated root ID")
	}
}
