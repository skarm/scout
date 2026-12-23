//go:build acceptance && cgo && !coreonly

package scout_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skarm/scout"
	"github.com/skarm/scout/internal/dev/provenance"
	"github.com/skarm/scout/internal/dev/replay"
	"github.com/skarm/scout/internal/dev/replaywire"
	"github.com/skarm/scout/report"
)

type reviewedCase struct {
	ID           string
	State        report.State
	Coverage     report.Completeness
	Decision     report.Decision
	Observations []provenance.Observation
}

// TestRecordedAcceptanceReviewedCases exercises the current native build on
// the reviewed inputs. The historical receipt check runs independently.
func TestRecordedAcceptanceReviewedCases(t *testing.T) {
	data, err := os.ReadFile("../../testdata/acceptance/reviewed-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []reviewedCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	const reviewedCount = 76
	if len(cases) != reviewedCount {
		t.Fatalf("got %d reviewed cases, want %d", len(cases), reviewedCount)
	}
	inputs := reviewedInputs(t, cases)
	opts := scout.DefaultOptions()
	opts.Concurrency.Workers = 1
	scanner, err := scout.New(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := scanner.Close(); err != nil {
			t.Error(err)
		}
	}()

	for _, want := range cases {
		t.Run(want.ID, func(t *testing.T) {
			checkReviewedCase(t, scanner, inputs[want.ID], want)
			checkSignatureCoverage(t, scanner, inputs[want.ID], want.Observations)
		})
	}
}

func checkReviewedCase(t *testing.T, scanner *scout.Scanner, input []byte, want reviewedCase) {
	t.Helper()
	var out bytes.Buffer
	options := replay.Options{Workers: 1, Timeout: 30 * time.Second}
	if _, err := replay.Run(t.Context(), scanner, bytes.NewReader(input), &out, options); err != nil {
		t.Fatal(err)
	}
	var got replaywire.Record
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != want.ID || got.Error != "" {
		t.Fatalf("unexpected replay ID %q or error %q", got.ID, got.Error)
	}
	if got.State != want.State || got.Coverage != want.Coverage || got.Decision != want.Decision {
		t.Errorf("state/coverage/decision = %s/%s/%s, want %s/%s/%s", got.State, got.Coverage, got.Decision, want.State, want.Coverage, want.Decision)
	}
	// Finding order is immaterial, but losing or duplicating a span is a regression.
	delta := make(map[provenance.Observation]int)
	for _, obs := range want.Observations {
		delta[obs]--
	}
	for _, f := range got.Findings {
		delta[provenance.Observation{RuleID: f.RuleID, Path: f.Location.Path, Start: f.Location.ByteStart, End: f.Location.ByteEnd}]++
	}
	for obs, n := range delta {
		if n != 0 {
			t.Errorf("%+v: count changed by %+d", obs, n)
		}
	}
}

func reviewedInputs(t *testing.T, cases []reviewedCase) map[string][]byte {
	t.Helper()
	inputs := make(map[string][]byte, len(cases))
	for _, tc := range cases {
		if tc.Observations == nil {
			t.Fatalf("missing observations for %s", tc.ID)
		}
		if _, exists := inputs[tc.ID]; exists || !replaywire.ValidDigest(tc.ID) {
			t.Fatalf("duplicate or invalid reviewed ID %q", tc.ID)
		}
		inputs[tc.ID] = nil
	}
	data, err := os.ReadFile("../../" + capturePath)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != captureSHA {
		t.Fatal("capture digest mismatch")
	}
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	lines := replaywire.NewJSONLScanner(reader)
	for lines.Scan() {
		var row struct{ ID string }
		if err := json.Unmarshal(lines.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		if previous, ok := inputs[row.ID]; ok {
			if previous != nil {
				t.Fatalf("duplicate capture %s", row.ID)
			}
			inputs[row.ID] = bytes.Clone(lines.Bytes())
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	for id, input := range inputs {
		if input == nil {
			t.Fatalf("missing capture %s", id)
		}
	}
	return inputs
}

// Replay retains the overall decision and evidence but omits per-engine
// status. Check it independently on each single-file signature fixture.
func checkSignatureCoverage(t *testing.T, scanner *scout.Scanner, input []byte, observations []provenance.Observation) {
	t.Helper()
	var rec struct {
		Files []struct {
			Name string
			Data []byte
		}
	}
	if err := json.Unmarshal(input, &rec); err != nil {
		t.Fatal(err)
	}
	if len(rec.Files) != 1 || !slices.ContainsFunc(observations, func(o provenance.Observation) bool { return strings.HasPrefix(o.RuleID, "YR") }) {
		return
	}
	file := rec.Files[0]
	run, err := scanner.Scan(t.Context(), scout.Reader(file.Name, bytes.NewReader(file.Data)))
	if err != nil && !errors.Is(err, scout.ErrIncomplete) {
		t.Fatal(err)
	}
	if len(run.Targets) != 1 {
		t.Fatalf("expected one target, got %d", len(run.Targets))
	}
	sig := run.Targets[0].Analysis.Signatures
	if !sig.Enabled || sig.Completeness != string(report.Complete) || len(sig.Outcomes) == 0 {
		t.Fatal("missing or incomplete YARA report", sig)
	}
	for _, out := range sig.Outcomes {
		if out.Status != report.OutcomeCompleted || out.Truncated || len(out.LimitReasons) != 0 {
			t.Fatal(out)
		}
	}
	for _, o := range observations {
		if !strings.HasPrefix(o.RuleID, "YR") {
			continue
		}
		if !slices.ContainsFunc(sig.Outcomes, func(out report.SignatureOutcome) bool {
			return out.Path == o.Path && slices.ContainsFunc(out.Matches, func(m report.SignatureMatch) bool {
				return len(m.Spans) > 0 && m.Spans[0].Start == o.Start && m.Spans[0].End == o.End
			})
		}) {
			t.Errorf("signature evidence missing at %+v", o)
		}
	}
}
