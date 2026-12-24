package configuration

import (
	"slices"
	"testing"

	"github.com/skarm/scout/report"
)

func TestTraceRouteStorage(t *testing.T) {
	x := fsTrace{tool: &report.Registration{}, memo: map[visit]callSummary{}}
	a, b, c := report.SourceRef{Path: "a"}, report.SourceRef{Path: "b"}, report.SourceRef{Path: "c"}
	via := []report.SourceRef{a, b, c}
	x.recordCause(c, via[:2], "short")
	x.recordCause(a, via, "first")
	x.recordCause(b, slices.Clone(via), "second")
	x.recordCause(b, via, "second")
	causes := x.tool.Causes
	if x.traceCost != 6 || len(causes) != 3 || x.limited {
		t.Fatalf("cost %d, causes %d", x.traceCost, len(causes))
	}
	for _, cause := range causes {
		if &cause.Via[0] != &causes[0].Via[0] || cap(cause.Via) != len(cause.Via) {
			t.Fatal("route storage not shared and clipped")
		}
	}
	key := visit{args: "call"}
	x.cache(key, "", via[:1], 1)
	summary := x.memo[key]
	if len(summary.causes) != 2 || !slices.Equal(summary.causes[0].Via, via[1:]) {
		t.Fatal("wrong memoized route suffix")
	}
	via[1] = a
	if causes[1].Via[1] != b || summary.causes[0].Via[0] != b {
		t.Fatal("retained caller-owned route")
	}
	for _, cause := range summary.causes {
		x.recordCause(cause.Location, slices.Concat([]report.SourceRef{c}, cause.Via), cause.Reason)
	}
	x.groupCauses()
	if len(x.tool.Causes) != 3 {
		t.Fatal("lost locations")
	}
	for _, cause := range x.tool.Causes[1:] {
		if len(cause.OtherRoutes) != 1 || !slices.Equal(cause.OtherRoutes[0].Via, []report.SourceRef{c, b, c}) || !slices.Equal(cause.Via, []report.SourceRef{a, b, c}) {
			t.Fatal("lost distinct routes")
		}
	}
}

func TestTraceReferenceLimit(t *testing.T) {
	for _, via := range [][]report.SourceRef{nil, {{Path: "caller"}}} {
		x := fsTrace{tool: &report.Registration{}}
		count := traceRefLimit - len(via)
		for i := range count {
			x.recordCause(report.SourceRef{ByteStart: i}, via, "reason")
		}
		x.recordCause(report.SourceRef{}, via, "reason")
		if x.traceCost != traceRefLimit || x.limited {
			t.Fatalf("cost %d limited %t", x.traceCost, x.limited)
		}
		x.recordCause(report.SourceRef{Path: "extra"}, via, "reason")
		x.recordCause(report.SourceRef{Path: "extra"}, via, "reason")
		if !x.limited || x.traceCost != traceRefLimit || len(x.tool.Causes) != count {
			t.Fatal("overran retained reference limit")
		}
	}
}
