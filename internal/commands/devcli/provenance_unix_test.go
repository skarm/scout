//go:build unix

package devcli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/skarm/scout/internal/commands/devcli"
	"github.com/skarm/scout/internal/dev/provenance"
	"github.com/skarm/scout/internal/dev/replaywire"
	"github.com/skarm/scout/report"
)

func TestProvenanceCompareResolvesSelectedRootBeforeTraversal(t *testing.T) {
	base := t.TempDir()
	actual := filepath.Join(base, "actual")
	child := filepath.Join(actual, "child")
	if err := os.MkdirAll(child, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(child, alias); err != nil {
		t.Fatal(err)
	}
	row := replaywire.Record{
		ID: fmt.Sprintf("%064x", 1), Version: "fixture", BudgetSeconds: 5,
		State: report.RunComplete, Coverage: report.Complete, Decision: report.Allow,
		RunDigest: fmt.Sprintf("sha256:%064x", 2),
	}
	data, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(actual, "replay.jsonl"), data, 0o600); err != nil {
		t.Fatal(err)
	}

	comparison, err := provenance.Compare(t.Context(), alias+"/..", "replay.jsonl", "replay.jsonl")
	if err != nil || comparison.BeforeInputs != 1 || comparison.AfterInputs != 1 {
		t.Fatalf("comparison lost the selected root: %+v, %v", comparison, err)
	}

	var out, diag bytes.Buffer
	args := []string{"provenance", "compare", "--root", alias + "/..", "--before", "replay.jsonl", "--replay", "replay.jsonl", "--output", "comparison.json"}
	if code := devcli.Run(t.Context(), args, &out, &diag); code != 0 {
		t.Fatalf("comparison returned %d: %s", code, &diag)
	}
	if data, err := os.ReadFile(filepath.Join(actual, "comparison.json")); err != nil || !json.Valid(data) {
		t.Fatalf("missing comparison under selected root: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(base, "comparison.json")); !os.IsNotExist(err) {
		t.Fatalf("unexpected output under lexical parent: %v", err)
	}
}
