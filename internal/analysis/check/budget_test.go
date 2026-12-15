package check_test

import (
	"context"
	"errors"
	"testing"

	"github.com/skarm/scout/internal/analysis/analysisbudget"
	"github.com/skarm/scout/internal/analysis/check"
)

func TestConsumeDistinguishesCancellationAndQuota(t *testing.T) {
	ctx, cancel := context.WithCancel(analysisbudget.WithLimit(t.Context(), 1))
	defer cancel()
	if err := check.Consume(ctx, 1); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := check.Consume(ctx, 1); !errors.Is(err, context.Canceled) || analysisbudget.Exhausted(ctx) {
		t.Fatalf("cancelled work reported as exhausted: %v", err)
	}
	if err := check.Consume(analysisbudget.WithLimit(t.Context(), 1), 2); !errors.Is(err, check.ErrOperationLimit) {
		t.Fatalf("missing quota error: %v", err)
	}
}
