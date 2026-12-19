package devcli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/skarm/scout/internal/commands/devcli"
)

func TestRegressionProvenance(t *testing.T) {
	const (
		manifest = "testdata/provenance/scout-current-review.json"
		summary  = "testdata/provenance/current/summary.json"
	)
	// All writes, including the deliberate destination collision, stay in the copy.
	root := t.TempDir()
	for _, name := range []string{
		manifest,
		summary,
		"testdata/acceptance/upstream-inputs.jsonl.gz",
		"testdata/provenance/baseline/replay.jsonl.gz",
		"testdata/provenance/current/replay.jsonl.gz",
		"testdata/provenance/current/comparison.json",
		"testdata/provenance/current/releasecheck.json",
	} {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	readSummary := func() []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, summary))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	verify := func(destination string) (int, string) {
		t.Helper()
		args := []string{"provenance", "verify", "--root", root, "--manifest", manifest}
		if destination != "" {
			args = append(args, "--output", destination)
		}
		var out, diag bytes.Buffer
		code := devcli.Run(t.Context(), args, &out, &diag)
		return code, diag.String()
	}

	before := readSummary()
	if code, diag := verify("verification.json"); code != 0 {
		t.Fatalf("initial verification failed with code %d: %s", code, diag)
	}
	if code, diag := verify(summary); code != 2 {
		t.Errorf("verification output must not replace the input summary: got code %d, want 2 (%s)", code, diag)
	}
	if after := readSummary(); !bytes.Equal(before, after) {
		t.Errorf("verification changed its own input summary (%d bytes became %d)", len(before), len(after))
	}
	if code, diag := verify(""); code != 0 {
		t.Errorf("verification after a rejected destination failed with code %d: %s", code, diag)
	}
}
