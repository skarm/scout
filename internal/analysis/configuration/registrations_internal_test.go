package configuration

import (
	"testing"

	"github.com/skarm/scout/report"
)

func TestRepeatedSourceGapKeepsDistinctEvidence(t *testing.T) {
	var r Registrations
	gap := report.AnalysisGap{Area: "capabilities", Path: "lib.ts", Start: 22, End: 28, Reason: "unresolved_path_flow", Review: true}
	for range 1200 {
		r.recordGap(gap)
	}
	gap.Path = "other.ts"
	r.recordGap(gap)
	gap.Reason = "runtime_roots_and_permissions"
	r.recordGap(gap)
	var a report.Assessment
	r.Report(&a)
	if len(a.Gaps) != 3 || a.Omitted != 0 || !a.NeedsReview() || a.Dimensions[0].Unresolved != 3 {
		t.Fatalf("lost distinct gaps: %+v", a)
	}
}
