package replaywire //nolint:testpackage // Exercise the same scanner with small byte budgets.

import (
	"strings"
	"testing"
)

func TestJSONLRecordByteLimit(t *testing.T) {
	const record = `{"id":1}`
	for _, ending := range []string{"", "\n", "\r\n"} {
		lines := newJSONLScanner(strings.NewReader(record+ending), len(record), 100)
		if !lines.Scan() || lines.Text() != record || lines.Scan() || lines.Err() != nil {
			t.Fatalf("record at limit with %q ending: %q, %v", ending, lines.Text(), lines.Err())
		}

		lines = newJSONLScanner(strings.NewReader(record+" "+ending), len(record), 100)
		if lines.Scan() || lines.Err() == nil {
			t.Fatalf("oversized record accepted with %q ending", ending)
		}
	}
}

func TestJSONLStreamCountsLineEndings(t *testing.T) {
	const input = "{}\r\n{}\n"
	lines := newJSONLScanner(strings.NewReader(input), 2, int64(len(input)))
	for i := range 2 {
		if !lines.Scan() || lines.Text() != "{}" {
			t.Fatalf("record %d at stream limit: %q, %v", i+1, lines.Text(), lines.Err())
		}
	}
	if lines.Scan() || lines.Err() != nil {
		t.Fatalf("expected EOF at stream limit: %v", lines.Err())
	}

	lines = newJSONLScanner(strings.NewReader(input), 2, int64(len(input))-1)
	if !lines.Scan() || lines.Scan() || lines.Err() == nil {
		t.Fatal("expected only the first record followed by a stream limit error")
	}
}
