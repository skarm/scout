package scout_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/scout"
	"github.com/skarm/scout/fetch"
	"github.com/skarm/scout/report"
)

func regressionScanner(t *testing.T, edit func(*scout.Options)) *scout.Scanner {
	t.Helper()
	o := scout.DefaultOptions()
	o.Profile = scout.Custom
	o.Checks = &scout.Checks{}
	if edit != nil {
		edit(&o)
	}
	s, err := scout.New(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func regressionRepo(t *testing.T, name, content string) scout.Target {
	t.Helper()
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	target, err := scout.RepositoryPath(d, scout.RepositoryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func TestRegressionBundleComparison(t *testing.T) {
	s := regressionScanner(t, nil)
	for _, tc := range []struct{ name, rule, before, after string }{
		{"package.json", "SC004", "{}", `{"scripts":{"postinstall":"echo hello"}}`},
		{"tools.json", "TC001", `{"tools":[{"name":"a"},{"name":"b"}]}`, `{"tools":[{"name":"a"},{"name":"a"}]}`},
	} {
		left, right := regressionRepo(t, tc.name, tc.before), regressionRepo(t, tc.name, tc.after)
		for _, want := range []string{"introduced", "not_observed"} {
			t.Run(tc.rule+"/"+want, func(t *testing.T) {
				run, err := s.Compare(t.Context(), left, right, scout.DefaultCompareOptions())
				if run.Comparison == nil || len(run.Targets) != 2 {
					t.Fatal(err)
				}
				if err := report.ValidateSealedRun(run); err != nil {
					t.Fatal(err)
				}
				for _, target := range run.Targets {
					if target.State != report.RunComplete {
						t.Fatalf("fixture incomplete: %s", target.State)
					}
				}
				if err != nil || !slices.ContainsFunc(run.Comparison.Findings, func(f report.FindingChange) bool { return f.RuleID == tc.rule && f.Change == want }) {
					t.Errorf("want %s, got state=%s, issues=%v", want, run.State, run.Comparison.Issues)
				}
			})
			left, right = right, left
		}
	}
}

func TestMalformedManifestDoesNotVerifyAbsence(t *testing.T) {
	s := regressionScanner(t, nil)
	before := regressionRepo(t, "package.json", "{")
	after := regressionRepo(t, "package.json", `{"scripts":{"postinstall":"echo hello"}}`)
	run, _ := s.Compare(t.Context(), before, after, scout.DefaultCompareOptions())
	if run.Comparison == nil || !slices.Contains(run.Comparison.Issues, "previous_finding_state_unverified") {
		t.Fatalf("missing unverified absence, state %s", run.State)
	}
}

func TestRegressionSingleFileChangeBudget(t *testing.T) {
	s := regressionScanner(t, nil)
	run, err := s.Compare(t.Context(), regressionRepo(t, "notes.txt", "a"), regressionRepo(t, "notes.txt", "b"), scout.CompareOptions{MaxChanges: 1})
	if run.Comparison == nil {
		t.Fatal(err)
	}
	if run.Targets[0].Analysis.Inspection.Limits.Capture != run.Targets[0].Analysis.Limits || run.Targets[0].Analysis.Inspection.Limits.Extraction != run.Targets[0].Analysis.Extraction.Limits {
		t.Fatal("allocated limits differ from inspection metadata")
	}
	d := run.Comparison
	if err != nil || d.Counts.FileChanges != 1 || d.OmittedChanges != 0 || d.Repository == nil || !slices.Equal(d.Repository.Files, []string{"notes.txt"}) {
		t.Fatalf("state=%s files=%d omitted=%d issues=%v", run.State, d.Counts.FileChanges, d.OmittedChanges, d.Issues)
	}
}

func TestRegressionInvalidRemotePinPreflight(t *testing.T) {
	s := regressionScanner(t, func(o *scout.Options) { d := fetch.DefaultOptions(); d.Enabled = true; o.Download = &d })
	for _, pin := range []scout.RemotePin{{SHA256: "bad"}, {Revision: "main"}} {
		target, err := scout.Remote("https://example.invalid/a.txt", pin)
		if err != nil {
			continue
		}
		r := strings.NewReader("local")
		run, err := s.ScanMany(t.Context(), []scout.Target{scout.Reader("notes.txt", r), target})
		if !errors.Is(err, scout.ErrInvalidInput) || r.Len() != len("local") || len(run.Targets) != 0 {
			t.Errorf("read %d bytes before rejecting pin, err=%q", len("local")-r.Len(), err)
		}
	}
}
