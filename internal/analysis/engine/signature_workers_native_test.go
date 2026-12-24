//go:build !coreonly && cgo

package engine_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/skarm/scout/internal/analysis/engine"
	"github.com/skarm/scout/internal/analysis/rendertext"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/signatures"
	"github.com/skarm/scout/report"
)

func TestSignatureWorkerParity(t *testing.T) {
	config := signatures.DefaultOptions()
	config.Enabled = true
	config.ExtraRules = []byte(`
rule FirstMarker { strings: $a = "first-marker" condition: $a }
rule SecondMarker { strings: $a = "second-marker" condition: $a }
rule SplitRune { strings: $a = { C3 } condition: $a }`)
	open := func(workers int) *signatures.Runtime {
		t.Helper()
		rt, err := signatures.Open(t.Context(), config, workers)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := rt.Close(); err != nil {
				t.Error(err)
			}
		})
		return rt
	}
	single, pool := open(1), open(4)
	for _, tc := range []struct {
		name, text, status string
		cancelled          bool
	}{
		{"complete", "ordinary", report.OutcomeCompleted, false},
		{"partial", "café", report.OutcomePartial, false},
		{"cancelled", "ordinary", report.OutcomeCancelled, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := artifact.New("directory", []artifact.File{
				artifact.NewFile("a.txt", []byte("second-marker"), false),
				artifact.NewFile("b.txt", []byte(tc.text), false),
				artifact.NewFile("c.txt", []byte("first-marker"), false),
			}, nil, nil, true)
			run := func(workers int, rt *signatures.Runtime) report.Analysis {
				e, err := engine.New(rendertext.Rules(), workers)
				if err != nil {
					t.Fatal(err)
				}
				e, err = e.WithSignatures(config)
				if err != nil {
					t.Fatal(err)
				}
				opts := options(report.DefaultCaptureLimits())
				opts.SignatureRuntime = rt
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.cancelled {
					cancel()
				}
				r, err := e.Run(ctx, snapshot, opts)
				if tc.cancelled && !errors.Is(err, context.Canceled) || !tc.cancelled && err != nil {
					t.Fatalf("workers=%d: %v", workers, err)
				}
				return r
			}
			serial, parallel := run(1, single), run(4, pool)
			if !reflect.DeepEqual(serial.Signatures, parallel.Signatures) || !reflect.DeepEqual(serial.Findings, parallel.Findings) || !reflect.DeepEqual(serial.Coverage, parallel.Coverage) {
				t.Fatalf("worker-dependent evidence: %+v vs %+v; findings %v vs %v; checks %v vs %v", serial.Signatures, parallel.Signatures, serial.Findings, parallel.Findings, serial.Coverage.Checks, parallel.Coverage.Checks)
			}
			s := serial.Signatures
			completeness := report.Partial
			if tc.status == report.OutcomeCompleted {
				completeness = report.Complete
			}
			if !s.Enabled || len(s.Outcomes) != 3 || s.Completeness != string(completeness) {
				t.Fatalf("signature plan: %+v", s)
			}
			for i, path := range []string{"a.txt", "b.txt", "c.txt"} {
				want := report.OutcomeCompleted
				if i == 1 || tc.cancelled {
					want = tc.status
				}
				if out := s.Outcomes[i]; out.Path != path || out.Status != want {
					t.Errorf("%s: %+v", path, out)
				}
			}
			want := 2
			if tc.cancelled {
				want = 0
			}
			if len(serial.Findings) != want {
				t.Fatalf("findings: %+v", serial.Findings)
			}
		})
	}
}
