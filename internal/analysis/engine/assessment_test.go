package engine //nolint:testpackage // Tests private plan reduction.

import (
	"testing"

	"github.com/skarm/scout/report"
)

func TestDiscoveryGapAssessmentUsesTaskOutcome(t *testing.T) {
	for _, status := range []string{report.OutcomeUnsupported, report.OutcomeFailed, ""} {
		var r report.Analysis
		r.Validation.Tasks = []report.AnalysisTask{{ID: "gap", Kind: "discovery_gap", AnalyzerID: "plugin_layout_unverified", Required: true}}
		want := status
		if status != "" {
			r.Validation.Outcomes = []report.TaskOutcome{{TaskID: "gap", Status: status}}
		} else {
			want = "missing_outcome"
		}
		var a report.Assessment
		assessPlan(&a, &r)
		if len(a.Gaps) != 1 || a.Gaps[0].Reason != want {
			t.Fatalf("status %q: %+v", status, a.Gaps)
		}
	}
}
