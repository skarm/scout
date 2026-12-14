package engine //nolint:testpackage // Exercises private coverage reduction and related-evidence admission.

import (
	"context"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/report"
)

func TestOperationLimitPreservesEarlierFileFailure(t *testing.T) {
	out := outcome{
		check:      report.Check{AnalyzerID: "example", Status: report.OutcomeFailed},
		fileChecks: []report.FileCheck{{Status: report.OutcomeFailed}, {Status: report.OutcomeNotRun}},
	}
	out.operationLimit(1, "second.txt")

	if out.check.Status != report.OutcomeFailed || out.fileChecks[0].Status != report.OutcomeFailed ||
		out.fileChecks[1].Status != report.OutcomePartial {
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
