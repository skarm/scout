package engine //nolint:testpackage // Exercises private coverage reduction and related-evidence admission.

import (
	"context"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/rendertext"
	"github.com/skarm/scout/internal/analysis/validation"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/report"
)

func TestOperationLimitPreservesEarlierFileFailure(t *testing.T) {
	out := outcome{
		check:        report.Check{AnalyzerID: "example", Status: report.OutcomeFailed},
		fileStatuses: []string{report.OutcomeFailed, report.OutcomeNotRun},
	}
	out.operationLimit(1, "second.txt")

	if out.check.Status != report.OutcomeFailed || out.fileStatuses[0] != report.OutcomeFailed ||
		out.fileStatuses[1] != report.OutcomePartial {
		t.Fatalf("later quota stop changed an earlier failure: %+v", out)
	}
}

func TestCoverageReducerUsesOutcomesWithoutDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*report.Analysis)
	}{
		{name: "inventory", alter: func(r *report.Analysis) { r.Artifact.InventoryComplete = false }},
		{name: "metadata", alter: func(r *report.Analysis) { r.Metadata.Completeness = report.Partial }},
		{name: "dependencies", alter: func(r *report.Analysis) {
			r.Dependencies.Manifests = []report.DependencyManifest{{Path: "go.mod", Status: report.OutcomePartial}}
		}},
		{name: "validation", alter: func(r *report.Analysis) { r.Validation.Completeness = report.Partial }},
		{
			name:  "extraction",
			alter: func(r *report.Analysis) { r.Extraction.Steps = []report.ExtractionStep{{Status: "partial"}} },
		},
		{
			name:  "signatures",
			alter: func(r *report.Analysis) { r.Signatures.Enabled = true; r.Signatures.Completeness = "partial" },
		},
		{
			name:  "semantic",
			alter: func(r *report.Analysis) { r.Semantic.Enabled = true; r.Semantic.Completeness = report.Partial },
		},
		{name: "vulnerabilities", alter: func(r *report.Analysis) {
			r.Vulnerabilities.Enabled = true
			r.Vulnerabilities.Completeness = report.Partial
		}},
		{name: "filecheck", alter: func(r *report.Analysis) { r.Coverage.Files[0].Checks[0].Status = "not_run" }},
		{name: "globalcheck", alter: func(r *report.Analysis) { r.Coverage.Checks[0].Status = "failed" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := completeAnalysis()
			tc.alter(&r)
			reduceCoverage(context.Background(), &r)
			if r.Coverage.Completeness == report.Complete {
				t.Fatal("unfinished child reported complete without a diagnostic")
			}
		})
	}
}

func TestCoverageReducerDerivesFreshState(t *testing.T) {
	r := completeAnalysis()
	r.Coverage.Completeness = report.Partial
	r.Coverage.Files[0].Completeness = report.Partial
	reduceCoverage(context.Background(), &r)
	if r.Coverage.Completeness != report.Complete || r.Coverage.Files[0].Completeness != report.Complete {
		t.Fatal("stale independently set status remained authoritative")
	}
}

func completeAnalysis() report.Analysis {
	var r report.Analysis
	r.Artifact.InventoryComplete = true
	r.Metadata.Completeness = report.Complete
	r.Validation.Completeness = report.Complete
	r.Coverage.Files = []report.FileCoverage{{
		Path:       "input.txt",
		ReadStatus: "captured",
		Checks: []report.FileCheck{{
			AnalyzerID: "test",
			Status:     "completed",
		}},
	}}
	r.Coverage.Checks = []report.Check{{AnalyzerID: "test", Status: "completed"}}
	return r
}

func TestSkippedHookSourceDoesNotInventParserOrAnalyzerGaps(t *testing.T) {
	gaps := map[string]bool{}
	addShellFileGaps(report.FileCoverage{ReadStatus: report.CaptureSkipped, Gaps: []string{report.GapAnalysisUnitLimit}}, document.File{}, gaps)
	if len(gaps) != 2 || !gaps["hook_source_not_captured"] || !gaps[report.GapAnalysisUnitLimit] {
		t.Fatalf("unexpected skipped file gaps: %v", gaps)
	}
	addShellFileGaps(report.FileCoverage{ReadStatus: report.CaptureCaptured}, document.File{}, gaps)
	if !gaps["hook_shell_unit_missing"] || !gaps["SH003:coverage_unavailable"] {
		t.Fatalf("lost missing checks for a captured file: %v", gaps)
	}
}

func TestAssessmentDistinguishesResolutionFromExecution(t *testing.T) {
	var r report.Analysis
	r.Dependencies.Declarations = []report.Dependency{{VersionSemantics: report.VersionUnresolved, Source: report.SourceRef{Path: "package.json", ByteStart: 9, ByteEnd: 13}}}
	r.Coverage.Files = []report.FileCoverage{{Path: "package.json", ReadStatus: report.CaptureCaptured, Units: []report.UnitCoverage{{Status: report.UnitParsedLimited}}}}
	r.Coverage.Checks = []report.Check{{AnalyzerID: "test", Status: report.OutcomeNotApplicable}}
	assess(&r)
	a := r.Coverage.Assessment
	if len(a.Gaps) != 1 || a.Gaps[0].Start != 9 || a.NeedsReview() {
		t.Fatalf("incorrect declaration gap: %+v", a)
	}
	a.Missing(report.AnalysisGap{Area: "data_flow", Reason: "unresolved_operation", Review: true})
	if !a.NeedsReview() {
		t.Fatal("material gap allowed")
	}
}

func TestAssessmentDetectsAbsentRuleOutcome(t *testing.T) {
	var r report.Analysis
	r.Validation.Tasks = []report.AnalysisTask{{ID: "task", Required: true, AnalyzerID: "rule"}}
	assess(&r)
	a := r.Coverage.Assessment
	if !a.NeedsReview() || len(a.Gaps) != 1 || a.Gaps[0].Check != "rule" {
		t.Fatalf("missing rule lost: %+v", a)
	}
}

func TestLockAndIntegrityObligations(t *testing.T) {
	var r report.Analysis
	r.Dependencies.Declarations = []report.Dependency{{LockStatus: "missing"}, {LockStatus: "unverified"}, {IntegrityStatus: "declared", LockStatus: "matched"}}
	assess(&r)
	if len(r.Coverage.Assessment.Gaps) != 3 {
		t.Fatalf("missing independent evidence gaps: %+v", r.Coverage.Assessment)
	}
}

func TestOmittedCheckRemainsPartial(t *testing.T) {
	f := artifact.NewFile("input.txt", []byte("ok"), false)
	docs := document.PrepareAll(t.Context(), []artifact.File{f})
	rule := report.Rule{ID: "omitted", Version: "1"}
	plan := validation.NewWithLimit([]report.File{f.Metadata()}, []report.Rule{{ID: "first", Version: "1"}, rule}, report.ComponentGraph{}, 1)
	got := new(Engine).runCheck(t.Context(), rendertext.Rules()[0], rule, docs, nil, 1, plan)
	if got.check.Status != report.OutcomePartial || len(got.fileStatuses) != 1 || got.fileStatuses[0] != statusNotPlanned {
		t.Fatalf("unplanned check misclassified: %+v", got)
	}
}
