package report_test

import (
	"reflect"
	"testing"

	"github.com/skarm/scout/report"
)

func TestObligationsRetainSitesAndAdmission(t *testing.T) {
	var r report.Analysis
	a := &report.Assessment{}
	r.Coverage.Assessment = a
	for i := range 1100 {
		a.Missing(report.AnalysisGap{Area: "capabilities", Reason: "unresolved_path_flow", Review: i%2 == 0, Start: i})
	}
	c := report.TraceCause{Reason: "effect", Location: report.SourceRef{Path: "source", ByteEnd: 10}}
	a.Registrations = []report.Registration{{Causes: []report.TraceCause{c}}}
	a.Endpoints = []report.Registration{{Causes: []report.TraceCause{{Reason: "other", Location: c.Location}, c}}}
	r.SummarizeEvidence()
	o := a.Obligations
	if o.Total != 1100 || o.Review != 550 || !a.NeedsReview() || len(o.Groups) != 2 || len(o.SharedCauses) != 1 || !reflect.DeepEqual(o.SharedCauses[0].References, []report.CauseReference{{Collection: "registrations", Registration: 0, Cause: 0}, {Collection: "mcp_endpoints", Registration: 0, Cause: 1}}) {
		t.Fatal(o)
	}
	seen := map[int]bool{}
	for _, g := range o.Groups {
		for _, i := range g.GapIndexes {
			if seen[i] || g.Review != a.Gaps[i].Review || g.Kind != "static" {
				t.Fatal(i)
			}
			seen[i] = true
		}
	}
	if len(seen) != len(a.Gaps) {
		t.Fatal(len(seen))
	}
	r.SummarizeEvidence()
	if !reflect.DeepEqual(o, a.Obligations) {
		t.Fatal("unstable summary")
	}
}
