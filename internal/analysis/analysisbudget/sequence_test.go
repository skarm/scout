package analysisbudget_test

import (
	"context"
	"testing"

	"github.com/skarm/scout/internal/analysis/analysisbudget"
)

type stops []analysisbudget.StopReason

func (s *stops) BudgetStopped(reason analysisbudget.StopReason) { *s = append(*s, reason) }

func TestSequenceRetainsFirstRefusal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cost   int
		cancel bool
		want   analysisbudget.StopReason
	}{
		{"negative", -1, false, analysisbudget.LimitReached},
		{"over-limit", 1, false, analysisbudget.LimitReached},
		{"cancelled", 1, true, analysisbudget.Cancelled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var observer stops
			q := analysisbudget.Sequence{Context: ctx, Limit: 5, Observer: &observer}
			if !q.Spend(5) || !q.Spend(0) || q.Stopped() || len(observer) != 0 {
				t.Fatal("exact completion should not stop the sequence")
			}
			if tc.cancel {
				cancel()
			}
			if q.Spend(tc.cost) || !q.Stopped() || q.Spend(0) || q.Used() != 5 || len(observer) != 1 || observer[0] != tc.want {
				t.Fatalf("used=%d stopped=%v notifications=%v", q.Used(), q.Stopped(), observer)
			}
		})
	}
}
