package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadTrustedSizedHandlesChangedStatSize(t *testing.T) {
	data := strings.Repeat("x", 700)
	for _, size := range []int64{550, 700, 900, 0, maxTrustedPreallocation + 1} {
		got, err := readTrustedSized(strings.NewReader(data), size)
		if err != nil || string(got) != data {
			t.Fatalf("stat size %d produced %d bytes and %v", size, len(got), err)
		}
	}

	got, err := readTrustedSized(io.LimitReader(strings.NewReader(data), 600), 550)
	if err != nil || string(got) != data[:600] {
		t.Fatalf("growing file bypassed read limit: %d bytes, %v", len(got), err)
	}

	failure := errors.New("read failure")
	got, err = readTrustedSized(trustedFailingReader{failure}, 550)
	if !errors.Is(err, failure) || len(got) != 551 {
		t.Fatalf("lost an error on a full read: %d bytes, %v", len(got), err)
	}
}

type trustedFailingReader struct{ err error }

func (r trustedFailingReader) Read(p []byte) (int, error) { return len(p), r.err }

func TestTrustedApprovalPreservesContextErrors(t *testing.T) {
	file := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := request{repo: repositoryRequest{project: "example", state: file, stateKey: file, stateEnvelope: file}}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer stop()
	for _, ctx := range []context.Context{cancelled, expired} {
		if _, err := r.trustedApproval(ctx); !errors.Is(err, ctx.Err()) {
			t.Errorf("got %v, want %v", err, ctx.Err())
		}
	}
}
