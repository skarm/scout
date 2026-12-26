package supplychain_test

import (
	"context"
	"errors"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/supplychain"
)

func TestDependencyChecksRespectCancellationWithoutDeclarations(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, rule := range supplychain.DependencyRules() {
		if _, err := rule.Find(ctx, document.File{}, 1); !errors.Is(err, context.Canceled) {
			t.Errorf("%s returned %v on cancelled input", rule.Rule().ID, err)
		}
	}
}
