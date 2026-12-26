package repopack_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/distribution/repopack"
)

func TestVerifyPreservesCancellation(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer stop()

	data := []byte(`{"payload":"e30=","envelope":{}}`)
	pin := repopack.Pin{Publisher: "test", Version: 1, SHA256: artifact.Hash([]byte("{}"))}
	for _, ctx := range []context.Context{cancelled, expired} {
		if _, err := repopack.Verify(ctx, data, nil, pin, time.Now()); !errors.Is(err, ctx.Err()) {
			t.Errorf("got %v, want %v", err, ctx.Err())
		}
	}
}
