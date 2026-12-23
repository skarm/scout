package report_test

import (
	"testing"

	"github.com/skarm/scout/report"
)

func TestGapRetentionDoesNotChangeAdmission(t *testing.T) {
	var a report.Assessment
	for range 2000 {
		a.Missing(report.AnalysisGap{Area: "resolution", Reason: "unresolved_version"})
	}
	if a.Omitted == 0 || a.NeedsReview() {
		t.Fatal("advisory overflow changed admission")
	}
	a.Missing(report.AnalysisGap{Area: "data_flow", Reason: "unknown_call", Review: true})
	if !a.NeedsReview() {
		t.Fatal("lost omitted material gap")
	}
}
