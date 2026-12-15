package registry

import (
	"context"
	"errors"
	"testing"
)

func TestRegistryPagePreservesCancellationAfterDownload(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var state captureState
	if _, err := state.acceptPage(ctx, []byte(`{"servers":[]}`)); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled page returned %v", err)
	}
	if len(state.snapshot.Pages) != 0 {
		t.Fatal("cancelled page was recorded as parsed")
	}
}
