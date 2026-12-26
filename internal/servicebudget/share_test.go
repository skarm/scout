package servicebudget_test

import (
	"testing"

	"github.com/skarm/scout/internal/servicebudget"
)

func TestRequestsPartition(t *testing.T) {
	ctx := t.Context()
	for total, want := range map[int][]int{0: {0, 0, 0}, 2: {1, 1, 0}, 6: {2, 2, 2}, 8: {3, 3, 2}} {
		for i, expected := range want {
			run := servicebudget.WithShare(ctx, i, len(want))
			if got := servicebudget.Requests(run, total); got != expected {
				t.Errorf("total %d run %d got %d, want %d", total, i, got, expected)
			}
		}
		if got := servicebudget.Requests(ctx, total); got != total {
			t.Errorf("standalone budget changed from %d to %d", total, got)
		}
	}
}
