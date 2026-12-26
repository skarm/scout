//nolint:testpackage // Exercises private target quotas and finalization cancellation observations.
package scout

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/scout/fetch"
	"github.com/skarm/scout/internal/buildinfo"
	"github.com/skarm/scout/osv"
	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"
	"github.com/skarm/scout/review"
)

type testReadFunc func(context.Context, []byte) (int, error)

func (f testReadFunc) ReadContext(ctx context.Context, p []byte) (int, error) {
	return f(ctx, p)
}

type nilSafeReader struct{}

func (*nilSafeReader) ReadContext(_ context.Context, p []byte) (int, error) {
	return copy(p, "ok"), io.EOF
}

func TestReaderFailuresStayWithTheirTarget(t *testing.T) {
	s := testScanner(t, basicOptions())
	for _, tc := range []struct {
		name   string
		target Target
	}{
		{"nil pointer", Reader("bad.txt", (*bytes.Reader)(nil))},
		{"negative count", ReaderContext("bad.txt", testReadFunc(func(context.Context, []byte) (int, error) {
			return -1, io.EOF
		}))},
		{"excess count", ReaderContext("bad.txt", testReadFunc(func(_ context.Context, p []byte) (int, error) {
			return len(p) + 1, io.EOF
		}))},
		{"panic", ReaderContext("bad.txt", testReadFunc(func(context.Context, []byte) (int, error) {
			panic("PRIVATE_STREAM_ERROR")
		}))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, err := s.ScanMany(t.Context(), []Target{tc.target, ReaderContext("ok.txt", (*nilSafeReader)(nil))})
			if !errors.Is(err, ErrIncomplete) || run.State != report.RunIncomplete || len(run.Targets) != 2 ||
				run.Targets[0].State != report.RunFailed || run.Targets[1].State != report.RunComplete {
				t.Fatalf("unexpected stream failure: state=%s error=%v", run.State, err)
			}
			if sealErr := report.ValidateSealedRun(run); sealErr != nil {
				t.Fatal(sealErr)
			}
			raw, encErr := json.Marshal(run)
			if encErr != nil || bytes.Contains(raw, []byte("PRIVATE_STREAM_ERROR")) || strings.Contains(err.Error(), "PRIVATE_STREAM_ERROR") {
				t.Error("unsafe stream failure report")
			}
		})
	}
}

func TestReaderPanicDuringCancellationRetainsPrefix(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	const prefix = "content"
	first := true
	input := testReadFunc(func(_ context.Context, p []byte) (int, error) {
		if first {
			first = false
			return copy(p, prefix), nil
		}
		cancel()
		panic("cancelled stream")
	})
	run, err := testScanner(t, basicOptions()).Scan(ctx, ReaderContext("input.txt", input))
	if !errors.Is(err, context.Canceled) || run.State != report.RunCancelled || len(run.Targets) != 1 {
		t.Fatalf("cancelled stream: state=%s error=%v", run.State, err)
	}
	artifact := run.Targets[0].Analysis.Artifact
	if artifact.InventoryComplete || len(artifact.Files) != 1 || artifact.Files[0].Size != int64(len(prefix)) {
		t.Fatal("lost partial stream evidence")
	}
}

func TestVersionUsesScoutBuildMetadata(t *testing.T) {
	previous := buildVersionOverride
	t.Cleanup(func() { buildVersionOverride = previous })
	buildVersionOverride = ""
	if got, want := Version(), buildinfo.ModuleVersion("github.com/skarm/scout"); got != want {
		t.Fatalf("version = %q, want module version %q", got, want)
	}

	buildVersionOverride = "linker-version"
	if got := Version(); got != buildVersionOverride {
		t.Fatalf("version = %q, want linker override %q", got, buildVersionOverride)
	}
}

func TestScannerOwnsServiceOptions(t *testing.T) {
	auth, err := fetch.NewGitCredentials("https://example.com", "user", "fixture")
	if err != nil {
		t.Fatal(err)
	}

	original := *auth
	download := fetch.DefaultOptions()
	download.Enabled, download.GitAuth = true, auth
	vulnerabilities := osv.DefaultOptions()
	vulnerabilities.Enabled, vulnerabilities.Snapshot = true, &osv.Snapshot{}
	o := basicOptions()
	o.Download, o.Vulnerabilities = &download, &vulnerabilities
	s := testScanner(t, o)

	*auth = fetch.GitCredentials{}
	if got := s.options.Download.GitAuth; got == nil || *got != original {
		t.Error("replacing caller credentials changed the scanner")
	}

	if got := s.options.Vulnerabilities.Snapshot; got == nil || got == vulnerabilities.Snapshot {
		t.Error("scanner did not retain an independent snapshot handle")
	}
}

func TestTargetQuotasPreserveRemaindersAndIndependentServiceBudgets(t *testing.T) {
	o := basicOptions()
	o.Limits.Capture.MaxTotalBytes, o.Limits.Capture.MaxFileBytes, o.Limits.Capture.MaxArchiveBytes = 10, 10, 10
	o.Limits.Capture.MaxFiles, o.Limits.Capture.MaxEntries = 5, 8
	o.Limits.MaxCaptureBytes, o.Limits.MaxCaptureFiles, o.Limits.MaxCaptureEntries = 10, 5, 8
	o.Limits.Extraction.MaxTotalBytes, o.Limits.Extraction.MaxObjectBytes, o.Limits.MaxExtractedBytes = 8, 8, 8
	o.Limits.Analysis.MaxOperations, o.Limits.MaxServiceRequests = 11, 5
	settings := review.DefaultOptions()
	settings.Enabled, settings.AllowSourceUpload = true, true
	settings.MaxRequests, settings.MaxInputBytes = 7, 65536
	o.Review = &ReviewOptions{Provider: forbiddenReviewer{}, Settings: settings}
	v := osv.DefaultOptions()
	v.Enabled, v.AllowNetwork = true, true
	o.Vulnerabilities = &v
	s := testScanner(t, o)
	for i, want := range []struct {
		capture, extracted    int64
		files, entries        int
		operations            uint64
		requests, sourceBytes int
	}{{capture: 4, extracted: 3, files: 2, entries: 3, operations: 4, requests: 1, sourceBytes: 21846}, {
		capture:     3,
		extracted:   3,
		files:       2,
		entries:     3,
		operations:  4,
		requests:    1,
		sourceBytes: 21845,
	}, {
		capture:     3,
		extracted:   2,
		files:       1,
		entries:     2,
		operations:  3,
		requests:    0,
		sourceBytes: 21845,
	}} {
		got := s.targetOptions(t.Context(), i, 3, report.ScanOperation)
		if got.Limits.Capture.MaxTotalBytes != want.capture || got.Limits.Capture.MaxFileBytes != want.capture || got.Limits.Capture.MaxArchiveBytes != want.capture || got.Limits.Capture.MaxFiles != want.files || got.Limits.Capture.MaxEntries != want.entries || got.Limits.Extraction.MaxTotalBytes != want.extracted || got.Limits.Extraction.MaxObjectBytes != want.extracted || got.Limits.Analysis.MaxOperations != want.operations {
			t.Fatalf("target %d resource quota changed: %+v", i, got.Limits)
		}
		if got.semanticQuota.Requests != want.requests || got.semanticQuota.InputBytes != want.sourceBytes || *got.vulnerabilityQuota != want.requests || got.Review.Settings != settings {
			t.Fatalf("target %d service allocation changed", i)
		}
	}
	comparison := o
	comparison.Limits.Capture.MaxTotalBytes, comparison.Limits.Capture.MaxFileBytes, comparison.Limits.Capture.MaxArchiveBytes, comparison.Limits.MaxCaptureBytes = 9, 9, 9, 9
	comparing := testScanner(t, comparison)
	before := comparing.targetOptions(t.Context(), 0, 2, report.CompareOperation)
	after := comparing.targetOptions(t.Context(), 1, 2, report.CompareOperation)
	if before.Limits != after.Limits || *before.semanticQuota != *after.semanticQuota || *before.vulnerabilityQuota != *after.vulnerabilityQuota || before.Limits.Capture.MaxTotalBytes != 4 {
		t.Fatal("comparison sides have different configured contracts")
	}
	before.semanticQuota.Requests = 99
	*before.vulnerabilityQuota = 99
	before.Vulnerabilities.MaxRequests = 99
	if after.semanticQuota.Requests == 99 || *after.vulnerabilityQuota == 99 || after.Vulnerabilities.MaxRequests == 99 || s.Limits() != o.Limits {
		t.Fatal("one target changed another target's quotas or scanner configuration")
	}
}

func TestFinalizationUsesOneCancellationObservationForStateAndError(t *testing.T) {
	s := testScanner(t, basicOptions())
	original, err := s.Scan(context.Background(), Reader("README.txt", strings.NewReader("ordinary harmless text")))
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	ctx := &observedContext{Context: cancelled}
	final, err := sealExecution(ctx, original, nil)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrIncomplete) || final.State != report.RunCancelled || final.Digest == "" || final.Digest == original.Digest || ctx.observations.Load() != 1 {
		t.Fatalf("finalization diverged: state=%s observations=%d err=%v", final.State, ctx.observations.Load(), err)
	}
	sealed, sealErr := report.SealRun(final)
	if sealErr != nil || sealed.Digest != final.Digest || original.State != report.RunComplete || len(original.Problems) != 0 {
		t.Fatalf("cancellation binding or caller input changed: %v", sealErr)
	}
	gate, err := policy.New(policy.Options{FailAt: report.High})
	if err != nil || gate.Evaluate(final, time.Now()).Decision == report.Allow {
		t.Fatal("finalization cancellation allowed admission")
	}
}

type observedContext struct {
	context.Context
	observations atomic.Int32
}

func (c *observedContext) Err() error {
	c.observations.Add(1)
	return c.Context.Err()
}

type forbiddenReviewer struct{}

func (forbiddenReviewer) Identity() review.Identity {
	return review.Identity{Provider: "test", Model: "test"}
}

func (forbiddenReviewer) Complete(context.Context, []byte) (review.Completion, error) {
	panic("request should not fit this quota")
}

func testScanner(t *testing.T, options Options) *Scanner {
	t.Helper()
	s, err := New(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func basicOptions() Options {
	o := DefaultOptions()
	o.Profile = Custom
	o.Checks = &Checks{}
	return o
}

func TestRepositorySignatureCaptureLimit(t *testing.T) {
	for _, limit := range []int{1, 4096, 4097, 10_000, report.MaxArtifactEntries} {
		o := DefaultOptions()
		o.Limits.Capture.MaxFiles = limit
		s, err := o.signatureOptions(Checks{YARA: true})
		if err != nil || !s.Enabled || s.MaxFiles != limit {
			t.Fatalf("capture limit %d: enabled=%t, signature limit=%d, error=%v", limit, s.Enabled, s.MaxFiles, err)
		}
	}
}

func TestRepositoryTargetContract(t *testing.T) {
	root := t.TempDir()
	target, err := RepositoryPath(root, RepositoryOptions{ProjectID: "example"})
	if err != nil || target.repositoryPlan().Scope != "full" || target.repositoryPlan().Project != "example" {
		t.Fatal(target, err)
	}
	for _, tc := range []struct{ path, scope, project string }{
		{"", "", ""},
		{root, "unknown", ""},
		{"https://example.invalid/repo", "full", ""},
		{root, "activation", "a/b"},
		{root, "full", strings.Repeat("x", 129)},
		{root, "full", "\xff"},
	} {
		if _, err := RepositoryPath(tc.path, RepositoryOptions{Scope: tc.scope, ProjectID: tc.project}); err == nil {
			t.Errorf("accepted %+v", tc)
		}
	}
}

func TestInvalidTargetConstructors(t *testing.T) {
	_, remote := Remote("bad address", RemotePin{})
	_, skill := SkillPath("")
	_, repo := RepositoryPath("", RepositoryOptions{})
	for _, err := range []error{remote, skill, repo} {
		if !errors.Is(err, ErrInvalidInput) {
			t.Errorf("constructor error %v", err)
		}
	}
}

func TestScanManyZeroAnalysisQuota(t *testing.T) {
	o := basicOptions()
	o.Limits.Analysis.MaxOperations = 1
	s := testScanner(t, o)
	input := strings.NewReader("unread")
	r, err := s.ScanMany(t.Context(), []Target{Reader("a.txt", strings.NewReader("a")), Reader("b.txt", input)})
	if !errors.Is(err, ErrIncomplete) || input.Len() != 6 {
		t.Fatalf("error %v, remaining %d", err, input.Len())
	}
	for _, p := range r.Problems {
		if p.TargetID == "target-1" && p.Code == "analysis_budget_exceeded" {
			return
		}
	}
	t.Fatalf("unexpected problems %+v", r.Problems)
}

func TestRunRetentionReconcilesFindingReferences(t *testing.T) {
	for _, limit := range []int{2, 4} {
		r := report.Run{Operation: report.ScanOperation}
		for i := range 2 {
			target := report.TargetResult{Index: i, State: report.RunComplete}
			a := &target.Analysis
			a.Findings = []report.Finding{{ID: "flow", Severity: report.High, SignatureLinks: []report.SignatureLink{{FindingID: "sig"}}}, {ID: "sig", Severity: report.Low}}
			a.Semantic.Assessments = []report.SemanticAssessment{{FindingID: "sig"}, {FindingID: "flow"}}
			a.Semantic.Tasks = []report.SemanticTask{{ID: "request", FindingIDs: []string{"sig", "flow"}}}
			r.Targets = append(r.Targets, target)
		}
		retainRunFindings(&r, limit)
		for _, target := range r.Targets {
			a := target.Analysis
			if len(a.Findings) != limit/2 || len(a.Findings[0].SignatureLinks) != limit/2-1 || len(a.Semantic.Assessments) != limit/2 || len(a.Semantic.Tasks[0].FindingIDs) != 2 || a.Semantic.Assessments[len(a.Semantic.Assessments)-1].FindingID != "flow" {
				t.Fatalf("limit %d: %+v %+v", limit, a.Findings, a.Semantic)
			}
		}
	}
}
