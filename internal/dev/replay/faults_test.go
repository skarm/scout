package replay //nolint:testpackage // Exercises private replay fault classification and accounting.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/skarm/scout"
	"github.com/skarm/scout/report"
)

func TestReplayBase64PaddingAcrossBlocks(t *testing.T) {
	// The padded quartet ends exactly at the streaming decoder's 1024-byte boundary.
	prefix := strings.Repeat("YWFh", 255)
	input := func(data string) []byte {
		return []byte(`{"id":"` + strings.Repeat("a", 64) + `","files":[{"name":"x.txt","data":"` + data + `"}]}`)
	}
	for _, tc := range []struct{ quartet, decoded string }{
		{quartet: "YQ==", decoded: "a"},
		{quartet: "YWI=", decoded: "ab"},
	} {
		t.Run(tc.quartet, func(t *testing.T) {
			limits := scout.DefaultOptions().Limits
			valid := prefix + tc.quartet
			got, err := decodeRecord(input(valid), limits)
			if err != nil || len(got.files) != 1 || string(got.files[0].data) != strings.Repeat("aaa", 255)+tc.decoded {
				t.Fatalf("valid padded input changed: files=%d rejection=%q err=%v", len(got.files), got.rejection, err)
			}
			invalid := input(valid + "Yg==")
			if _, err := decodeRecord(invalid, limits); err == nil {
				t.Fatal("data after padding accepted as a truncated file")
			}
			limits.Capture.MaxFileBytes = 1
			if _, err := decodeRecord(invalid, limits); err == nil {
				t.Fatal("size refusal masked malformed base64")
			}
		})
	}
}

func TestCancelledReplayCoverage(t *testing.T) {
	for _, tc := range []struct{ received, want report.Completeness }{
		{want: report.Failed},
		{received: report.Partial, want: report.Partial},
		{received: report.Complete, want: report.Complete},
	} {
		target := report.TargetResult{State: report.RunCancelled}
		target.Analysis.Coverage.Completeness = tc.received
		answer := initialResult(record{id: strings.Repeat("a", 64)}, Options{Timeout: time.Second})
		answer.State, answer.Error = target.State, errorReplayDeadline
		acceptAnalysis(&answer, target)
		if err := answer.Validate(scout.Version()); err != nil || answer.Coverage != tc.want {
			t.Fatalf("cancelled target with coverage %q produced %q, want %q: %v", tc.received, answer.Coverage, tc.want, err)
		}
	}
}

func TestCaptureUnicodeFilenamesArePreserved(t *testing.T) {
	for _, tc := range []struct{ encoded, want string }{
		{encoded: `"paired-\ud83d\ude42.txt"`, want: "paired-🙂.txt"},
		{encoded: `"literal-�.txt"`, want: "literal-�.txt"},
		{encoded: `"escaped-\ufffd.txt"`, want: "escaped-�.txt"},
	} {
		t.Run(tc.encoded, func(t *testing.T) {
			data := `{"id":"` + strings.Repeat("a", 64) + `","files":[{"name":` + tc.encoded + `,"data":"b2s="}]}`
			got, err := decodeRecord([]byte(data), scout.DefaultOptions().Limits)
			if err != nil || got.rejection != "" || len(got.files) != 1 || got.files[0].name != tc.want {
				t.Fatalf("filename did not survive decoding: %+v, %v", got, err)
			}
		})
	}
}

func TestReplayFaultPriorityKeepsCoverageGapsDistinctFromExecutionFaults(t *testing.T) {
	for _, tc := range []struct {
		name      string
		state     report.State
		digest    string
		targets   int
		scanErr   error
		cancelled bool
		want      string
	}{
		{
			name:      "deliberate_gap",
			state:     report.RunIncomplete,
			digest:    "binding",
			targets:   1,
			scanErr:   scout.ErrIncomplete,
			cancelled: false,
			want:      "",
		},
		{
			name:      "cancelled",
			state:     report.RunCancelled,
			digest:    "binding",
			targets:   1,
			scanErr:   nil,
			cancelled: false,
			want:      "replay_deadline",
		},
		{
			name:      "deadline",
			state:     report.RunIncomplete,
			digest:    "binding",
			targets:   1,
			scanErr:   scout.ErrIncomplete,
			cancelled: true,
			want:      "replay_deadline",
		},
		{
			name:      "complete_before_cancel",
			state:     report.RunComplete,
			digest:    "binding",
			targets:   1,
			scanErr:   nil,
			cancelled: true,
			want:      "",
		},
		{
			name:      "missing_binding",
			state:     report.RunComplete,
			digest:    "",
			targets:   1,
			scanErr:   nil,
			cancelled: false,
			want:      "replay_runtime_error",
		},
		{
			name:      "missing_target",
			state:     report.RunComplete,
			digest:    "binding",
			targets:   0,
			scanErr:   nil,
			cancelled: false,
			want:      "replay_runtime_error",
		},
		{
			name:      "execution_error",
			state:     report.RunComplete,
			digest:    "binding",
			targets:   1,
			scanErr:   errors.New("fixture failure"),
			cancelled: false,
			want:      "replay_runtime_error",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancelled {
				cancel()
			}
			answer := result{State: tc.state}
			acceptFaults(&answer, ctx, report.Run{
				State:   tc.state,
				Digest:  tc.digest,
				Targets: make([]report.TargetResult, tc.targets),
			}, tc.scanErr)
			if answer.Error != tc.want {
				t.Fatal(answer)
			}
			if tc.want == "replay_runtime_error" && answer.State != report.RunFailed {
				t.Fatal("runtime fault retained successful state", answer)
			}
		})
	}
}
