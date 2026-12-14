package engine_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/engine"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/signatures"
	"github.com/skarm/scout/osv"
	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"
	"github.com/skarm/scout/review"
)

func TestCancelledChecksRetainFileCoverage(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e, err := engine.New([]check.Analyzer{fake{id: "WAIT", find: func(context.Context, document.File, int) (check.Result, error) {
		t.Error("check executed without an available slot")
		return check.Result{}, nil
	}}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	o := options(report.DefaultCaptureLimits())
	o.Slots = make(chan struct{}, 1)
	o.Slots <- struct{}{}
	// Checks that cannot acquire a slot still need per-file terminal outcomes.
	cancel()
	r, err := e.Run(ctx, fixture(), o)
	if !errors.Is(err, context.Canceled) || r.Coverage.Completeness == report.Complete || len(r.Coverage.Files) != 1 {
		t.Fatalf("cancelled coverage lost: %+v %v", r.Coverage, err)
	}
	for _, file := range r.Coverage.Files {
		found := false
		for _, check := range file.Checks {
			if check.AnalyzerID == "WAIT" {
				found = check.Status == report.OutcomeCancelled
			}
		}
		if !found {
			t.Fatalf("missing cancelled file check: %+v", file)
		}
	}
}

func TestFailuresNeverAllow(t *testing.T) {
	for _, tc := range []struct {
		name string
		fn   func(context.Context, document.File, int) (check.Result, error)
	}{
		{name: "limit with failure", fn: func(context.Context, document.File, int) (check.Result, error) {
			return check.Result{}, errors.Join(check.ErrOperationLimit, errors.New("other error"))
		}},
		{name: "error", fn: func(context.Context, document.File, int) (check.Result, error) {
			return check.Result{}, errors.New("SECRET_SENTINEL")
		}},
		{
			name: "panic",
			fn:   func(context.Context, document.File, int) (check.Result, error) { panic("SECRET_SENTINEL") },
		},
		{name: "bad-span", fn: func(context.Context, document.File, int) (check.Result, error) {
			return check.Result{Matches: []check.Match{{Start: 0, End: 99}}}, nil
		}},
		{name: "budget", fn: func(context.Context, document.File, int) (check.Result, error) {
			return check.Result{Matches: []check.Match{{Start: 0, End: 1}, {Start: 0, End: 1}}}, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := engine.New([]check.Analyzer{fake{id: "FAIL", find: tc.fn}}, 1)
			if err != nil {
				t.Fatal(err)
			}
			l := report.DefaultCaptureLimits()
			l.MaxFindings = 1
			r, err := e.Run(context.Background(), fixture(), options(l))
			if err != nil {
				t.Fatal(err)
			}
			if r.Coverage.Completeness != "partial" || decision(r) == "allow" || r.Coverage.Checks[0].Status != "failed" {
				t.Fatalf("failed analyzer allowed: %+v", r)
			}
			for _, d := range r.Diagnostics {
				if d.Message == "SECRET_SENTINEL" {
					t.Fatal("exception leaked")
				}
			}
		})
	}
}

func TestOperationLimitRetainsPartialFindings(t *testing.T) {
	e, err := engine.New([]check.Analyzer{fake{id: "LIMIT", find: func(context.Context, document.File, int) (check.Result, error) {
		return check.Result{Matches: []check.Match{{Start: 0, End: 1}}}, check.ErrOperationLimit
	}}}, 1)
	if err != nil {
		t.Fatal(err)
	}

	r, err := e.Run(t.Context(), fixture(), options(report.DefaultCaptureLimits()))
	if err != nil {
		t.Fatal(err)
	}

	summary := r.Coverage.Checks[0]
	if summary.Status != report.OutcomePartial || summary.FilesDone != 0 || r.Coverage.Files[0].Checks[0].Status != report.OutcomePartial ||
		r.Coverage.Completeness != report.Partial || len(r.Findings) != 1 || decision(r) != "block" {
		t.Fatalf("unexpected result after operation limit: %+v", summary)
	}

	found := false
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "analyzer_failed" {
			t.Fatal("operation quota reported as analyzer failure")
		}
		if diagnostic.Code == "operation_limit" && diagnostic.Path == "SKILL.md" && diagnostic.AffectsScope {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing operation limit: %+v", r.Diagnostics)
	}
}

func TestFailurePreservesOtherFindings(t *testing.T) {
	e, err := engine.New([]check.Analyzer{
		fake{id: "GOOD", find: func(context.Context, document.File, int) (check.Result, error) {
			return check.Result{Matches: []check.Match{{Start: 0, End: 1}}}, nil
		}},
		fake{id: "BAD", find: func(context.Context, document.File, int) (check.Result, error) {
			return check.Result{}, errors.New("failed")
		}},
	}, 2)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Run(context.Background(), fixture(), options(report.DefaultCaptureLimits()))
	if err != nil || len(r.Findings) != 1 || decision(r) != "block" || r.Coverage.Completeness != "partial" {
		t.Fatal("failure discarded evidence")
	}
}

func TestEngineRejectsInvalidConfig(t *testing.T) {
	good := fake{
		id:   "A",
		find: func(context.Context, document.File, int) (check.Result, error) { return check.Result{}, nil },
	}
	for _, tc := range []struct {
		name    string
		checks  []check.Analyzer
		workers int
	}{{name: "none", checks: nil, workers: 1}, {name: "nil", checks: []check.Analyzer{nil}, workers: 1}, {
		name:    "duplicate",
		checks:  []check.Analyzer{good, good},
		workers: 1,
	}, {
		name:    "workers",
		checks:  []check.Analyzer{good},
		workers: 0,
	}} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := engine.New(tc.checks, tc.workers); err == nil {
				t.Fatal("invalid config accepted")
			}
		})
	}
}

func TestPartialResultOnErrorIsPreserved(t *testing.T) {
	e, err := engine.New([]check.Analyzer{fake{
		id: "PARTIAL",
		find: func(context.Context, document.File, int) (check.Result, error) {
			return check.Result{Matches: []check.Match{{Start: 0, End: 1}}}, errors.New("SECRET_SENTINEL")
		},
	}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Run(context.Background(), fixture(), options(report.DefaultCaptureLimits()))
	if err != nil || len(r.Findings) != 1 || decision(r) != "block" || r.Coverage.Completeness != "partial" || r.Coverage.Checks[0].FilesDone != 0 {
		t.Fatalf("partial evidence lost: %+v %v", r, err)
	}
}

func TestInvalidTraceRejected(t *testing.T) {
	for _, trace := range [][]check.Trace{
		{{Role: "SECRET_SENTINEL", Start: 0, End: 1}},
		{{Role: "source", Start: 0, End: 99}},
		make([]check.Trace, 9),
	} {
		e, err := engine.New([]check.Analyzer{fake{
			id: "TRACE",
			find: func(context.Context, document.File, int) (check.Result, error) {
				return check.Result{Matches: []check.Match{{Start: 0, End: 1, Trace: trace}}}, nil
			},
		}}, 1)
		if err != nil {
			t.Fatal(err)
		}
		r, err := e.Run(context.Background(), fixture(), options(report.DefaultCaptureLimits()))
		if err != nil || len(r.Findings) != 0 || r.Coverage.Completeness != "partial" {
			t.Fatal("invalid trace accepted")
		}
	}
}

func TestFindingSeverityCannotExceedRuleMaximum(t *testing.T) {
	for _, tc := range []struct {
		severity report.Severity
		valid    bool
		decision report.Decision
	}{
		{severity: report.Low, valid: true, decision: report.Review}, {
			severity: "",
			valid:    true,
			decision: report.Block,
		}, {
			severity: report.Critical,
			valid:    false,
			decision: report.Review,
		}, {
			severity: report.Severity("unknown"),
			valid:    false,
			decision: report.Review,
		},
	} {
		name := string(tc.severity)
		if name == "" {
			name = "rule_default"
		}
		t.Run(name, func(t *testing.T) {
			a := fake{id: "SEVERITY", find: func(context.Context, document.File, int) (check.Result, error) {
				return check.Result{Matches: []check.Match{{Start: 0, End: 1, Severity: tc.severity}}}, nil
			}}
			e, err := engine.New([]check.Analyzer{a}, 1)
			if err != nil {
				t.Fatal(err)
			}
			r, err := e.Run(context.Background(), fixture(), options(report.DefaultCaptureLimits()))
			if err != nil {
				t.Fatal(err)
			}
			if tc.valid {
				if len(r.Findings) != 1 || decision(r) != tc.decision {
					t.Fatalf("valid severity: %+v", r)
				}
			} else if len(r.Findings) != 0 || r.Coverage.Completeness != report.Partial || decision(r) == report.Allow {
				t.Fatalf("invalid severity accepted: %+v", r)
			}
		})
	}
}

func TestAnalyzerContextLabelsAreBoundedAndScannerOwned(t *testing.T) {
	for _, signals := range [][]string{{"SENTINEL_UNTRUSTED_LABEL"}, {"registry_assertion", "registry_assertion", "registry_assertion", "registry_assertion", "registry_assertion", "registry_assertion", "registry_assertion", "registry_assertion", "registry_assertion"}} {
		a := fake{id: "CONTEXT", find: func(context.Context, document.File, int) (check.Result, error) {
			return check.Result{Matches: []check.Match{{Start: 0, End: 1, ContextSignals: signals}}}, nil
		}}
		e, err := engine.New([]check.Analyzer{a}, 1)
		if err != nil {
			t.Fatal(err)
		}
		r, err := e.Run(context.Background(), fixture(), options(report.DefaultCaptureLimits()))
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Findings) != 0 || r.Coverage.Completeness != report.Partial || decision(r) == report.Allow {
			t.Fatalf("unvalidated context accepted: %+v", r)
		}
	}
}

func TestIncompleteCaptureWithoutDiagnosticNeverCompletes(t *testing.T) {
	e, err := engine.New([]check.Analyzer{fake{
		id:   "OK",
		find: func(context.Context, document.File, int) (check.Result, error) { return check.Result{}, nil },
	}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := artifact.New("directory", []artifact.File{artifact.NewFile("SKILL.md", []byte("ordinary prose"), false)}, nil, nil, false)
	result, err := e.Run(context.Background(), snapshot, options(report.DefaultCaptureLimits()))
	if err != nil || result.Coverage.Completeness != report.Partial || result.Artifact.InventoryComplete {
		t.Fatalf("incomplete capture incorrectly completed: %+v,%v", result.Coverage, err)
	}
}

func TestSignatureCoverageReportsCompletedInputsAndObservedFindings(t *testing.T) {
	if !signatures.Backend().Available {
		t.Skip("native signatures backend unavailable")
	}
	e, err := engine.New([]check.Analyzer{fake{
		id:   "OK",
		find: func(context.Context, document.File, int) (check.Result, error) { return check.Result{}, nil },
	}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	signatureOptions := signatures.DefaultOptions()
	signatureOptions.Enabled = true
	signatureOptions.ExtraRules = []byte(`
rule FixtureWord { strings: $s = "fixture-marker" condition: $s }
rule FixtureByte { strings: $s = { C3 } condition: $s }
`)
	e, err = e.WithSignatures(signatureOptions)
	if err != nil {
		t.Fatal(err)
	}
	files := []artifact.File{
		artifact.NewFile("marker.txt", []byte("fixture-marker"), false),
		artifact.NewFile("text.txt", []byte("café"), false),
	}
	snapshot := artifact.New("directory", files, nil, nil, true)
	r, err := e.Run(t.Context(), snapshot, options(report.DefaultCaptureLimits()))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || !slices.Equal(r.Findings[0].SignatureNames, []string{"FixtureWord"}) {
		t.Fatalf("unexpected findings for the source spans: %+v", r.Findings)
	}
	if r.Signatures.Completeness != string(report.Partial) || len(r.Signatures.Outcomes) != 2 {
		t.Fatalf("unexpected signature execution: %+v", r.Signatures)
	}
	for _, step := range r.Signatures.Outcomes {
		want := report.OutcomeCompleted
		if step.Path == "text.txt" {
			want = report.OutcomePartial
		}
		if step.Status != want {
			t.Errorf("signature outcome for %s = %s, want %s", step.Path, step.Status, want)
		}
	}
	index := slices.IndexFunc(r.Coverage.Checks, func(c report.Check) bool { return c.AnalyzerID == "yara-x" })
	if index < 0 {
		t.Fatal("missing YARA-X coverage summary")
	}
	summary := r.Coverage.Checks[index]
	if summary.Status != report.OutcomePartial || summary.FilesTotal != 2 || summary.FilesDone != 1 || summary.Findings != 1 {
		t.Errorf("incorrect YARA-X coverage summary: %+v", summary)
	}
}

type fake struct {
	id   string
	find func(context.Context, document.File, int) (check.Result, error)
}

func (a fake) Rule() report.Rule {
	return report.Rule{ID: a.id, Version: "1", Severity: report.High, Title: "test", Method: "test"}
}
func (a fake) AppliesTo(document.File) bool { return true }
func (a fake) Find(ctx context.Context, f document.File, n int) (check.Result, error) {
	return a.find(ctx, f, n)
}

func options(limits report.CaptureLimits) engine.RunOptions {
	return engine.RunOptions{
		Engine: report.EngineIdentity{Version: "fixture", RulepackDigest: "sha256:fixture"}, Profile: "custom",
		Limits: limits, Extraction: report.DefaultExtractionLimits(),
		Harness: report.HarnessOptions{Host: "auto"}, Semantic: review.DefaultOptions(),
		Vulnerabilities: osv.DefaultOptions(),
	}
}

func fixture() artifact.Snapshot {
	return artifact.New("directory", []artifact.File{artifact.NewFile("SKILL.md", []byte("x"), false)}, nil, nil, true)
}

func decision(r report.Analysis) report.Decision {
	state := report.RunComplete
	if r.Coverage.Completeness != report.Complete {
		state = report.RunIncomplete
	}
	run, err := report.SealRun(report.Run{
		Operation: report.ScanOperation,
		State:     state,
		Targets: []report.TargetResult{{
			ID:       "fixture",
			Index:    0,
			State:    state,
			Analysis: r,
		}},
	})
	if err != nil {
		panic(err)
	}
	gate, err := policy.New(policy.Options{ID: "test", FailAt: report.High, ReviewBelowThreshold: true})
	if err != nil {
		panic(err)
	}
	return gate.Evaluate(run, time.Unix(0, 0).UTC()).Decision
}
