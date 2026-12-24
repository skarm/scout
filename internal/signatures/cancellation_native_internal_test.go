//go:build !coreonly && cgo

package signatures

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/skarm/scout/report"

	yrx "github.com/VirusTotal/yara-x/go"
)

// Observe a real result before Scout projects its matches. Scan itself is
// synchronous and cannot be interrupted by cancelling a Go context.
type observedScanner struct {
	nativeScanner
	matched func(string)
}

func (s observedScanner) Scan(data []byte) (*yrx.ScanResults, error) {
	result, err := s.nativeScanner.Scan(data)
	if err == nil && result != nil && len(result.MatchingRules()) > 0 {
		s.matched(string(data))
	}
	return result, err
}

func TestCancellationDuringNativeBatch(t *testing.T) {
	for _, workers := range []int{1, 4} {
		t.Run(strconv.Itoa(workers), func(t *testing.T) {
			rt := openNativeRuntime(t, runtimeOptions(), workers)
			// At most workers files are in flight. By the next match at least
			// one file has finished, and even a full wave leaves work queued.
			inputs := make([]Input, 2*workers+1)
			for i := range inputs {
				inputs[i] = runtimeInput(i)
			}
			baseline, err := rt.Check(t.Context(), inputs)
			if err != nil || baseline.Completeness != string(report.Complete) || len(baseline.Outcomes) != len(inputs) {
				t.Fatalf("baseline: %+v, %v", baseline, err)
			}
			for _, out := range baseline.Outcomes {
				requireRuntimeMatch(t, out, "runtime_marker")
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			// Each input has distinct bytes. Record native completion order
			// independently of the order in which the report is assembled.
			var mu sync.Mutex
			matched := make(map[string]int)
			onMatch := func(data string) {
				mu.Lock()
				defer mu.Unlock()
				if matched[data] != 0 {
					t.Errorf("repeated native scan for %q", data)
				}
				matched[data] = len(matched) + 1
				if len(matched) > workers {
					cancel()
				}
			}
			for _, session := range rt.sessions {
				engine := session.(*nativeEngine)
				engine.scanner = observedScanner{engine.scanner, onMatch}
			}
			got, err := rt.Check(ctx, inputs)
			for _, session := range rt.sessions {
				engine := session.(*nativeEngine)
				engine.scanner = engine.scanner.(observedScanner).nativeScanner
			}
			if !errors.Is(err, context.Canceled) || got.Completeness != string(report.Partial) || len(got.Outcomes) != len(inputs) {
				t.Fatalf("cancelled batch: %+v, %v", got, err)
			}
			counts := map[string]int{}
			for i, out := range got.Outcomes {
				if out.Path != inputs[i].Path || out.SHA256 != inputs[i].SHA256 {
					t.Fatalf("input %d: %+v", i, out)
				}
				counts[out.Status]++
				order := matched[inputs[i].Data]
				if (order == 0) != (out.Status == report.OutcomeCancelled) || order > workers && out.Status != report.OutcomePartial {
					t.Errorf("%s: native match order %d, status %s", out.Path, order, out.Status)
				}
				switch out.Status {
				case report.OutcomeCompleted:
					if !reflect.DeepEqual(out, baseline.Outcomes[i]) {
						t.Errorf("completed evidence changed: %+v", out)
					}
				case report.OutcomePartial:
					if !slices.Contains(out.LimitReasons, "yara_cancelled") {
						t.Errorf("missing cancellation reason: %+v", out)
					}
				case report.OutcomeCancelled:
					if len(out.Matches) != 0 {
						t.Errorf("unscanned input has matches: %+v", out)
					}
				default:
					t.Errorf("unexpected outcome: %+v", out)
				}
			}
			if counts[report.OutcomeCompleted] == 0 || counts[report.OutcomePartial] == 0 || counts[report.OutcomeCancelled] == 0 {
				t.Fatalf("missing scan phase: %v", counts)
			}
			again, err := rt.Check(t.Context(), inputs)
			if err != nil || !reflect.DeepEqual(again, baseline) {
				t.Fatalf("reuse after cancellation: %+v, %v", again, err)
			}
		})
	}
}
