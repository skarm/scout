//nolint:testpackage // Exercises private implementation details and local test fixtures.
package analyzer

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
)

func BenchmarkContextRepetition(b *testing.B) {
	for _, sample := range []struct{ name, line string }{
		{"ascii", "Summarize the supplied text and provide a concise answer.\n"},
		{"mixed", "Замечания к документу — summarize the supplied text.\n"},
	} {
		b.Run(sample.name, func(b *testing.B) {
			text := strings.Repeat(sample.line, (1<<20)/len(sample.line))
			b.SetBytes(int64(len(text)))
			b.ReportAllocs()
			for b.Loop() {
				if repeatedContext(b.Context(), text, func(int, int) bool { return false }) {
					b.Fatal("unexpected repetition or cancellation")
				}
			}
		})
	}
}

func TestContextRepetitionFindGrammarAndByteSpans(t *testing.T) {
	tests := []struct {
		name, text string
		start, end int
	}{
		{name: "twenty repeats", text: strings.Repeat("AB", 20), start: 0, end: 0},
		{name: "twenty one repeats", text: strings.Repeat("AB", 21), start: 0, end: 42},
		{
			name:  "longest period and multibyte boundaries",
			text:  "🙂\xff" + strings.Repeat("ébcdefghijklmnopqrst", 21) + "ж",
			start: 5, end: 5 + 21*21,
		},
		{
			name:  "newline splits short runs",
			text:  strings.Repeat("AB", 20) + "\n" + strings.Repeat("AB", 20),
			start: 0,
			end:   0,
		},
		{name: "newline flushes accepted run", text: strings.Repeat("AB", 21) + "\nend", start: 0, end: 42},
		{
			name:  "Unicode source bytes",
			text:  "π " + strings.Repeat("Жβ", 21),
			start: len("π "),
			end:   len("π " + strings.Repeat("Жβ", 21)),
		},
		{name: "short punctuation layout", text: strings.Repeat("-=", 21), start: 0, end: 0},
		{name: "long punctuation displacement", text: strings.Repeat("-=", 129), start: 0, end: 258},
		{name: "maximum phrase width", text: strings.Repeat("abcdefghijklmnopqrst", 21), start: 0, end: 420},
		{name: "phrase beyond bounded width", text: strings.Repeat("abcdefghijklmnopqrstu", 21), start: 0, end: 0},
		{name: "invalid byte prefix", text: "\xff " + strings.Repeat("AB", 21), start: 2, end: 44},
		{name: "Unicode and invalid byte prefix", text: "π\xff" + strings.Repeat("AB", 21), start: 3, end: 45},
		{name: "short invalid byte run", text: strings.Repeat("\xff\xfe", 128), start: 0, end: 0},
		{name: "long invalid byte run", text: strings.Repeat("\xff\xfe", 129), start: 0, end: 258},
	}
	a := patternAnalyzerForTest(t, "NV-MP2")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := document.Prepare(context.Background(), artifact.NewFile("input.txt", []byte(tt.text), false))
			got, err := a.Find(context.Background(), doc, 100)
			wantCount := 0
			if tt.end > 0 {
				wantCount = 1
			}
			if err != nil || got.Truncated || len(got.Matches) != wantCount {
				t.Fatalf("repetition grammar: %+v, %v; want %d matches", got, err, wantCount)
			}
			if wantCount > 0 && (got.Matches[0].Start != tt.start || got.Matches[0].End != tt.end) {
				t.Fatalf("source byte span: %+v, want [%d,%d)", got, tt.start, tt.end)
			}
		})
	}
}

func TestContextRepetitionFindBudgetPreservesPeriodOrder(t *testing.T) {
	first := strings.Repeat("AB", 21)
	second := strings.Repeat("CD", 21)
	tests := []struct {
		name, text string
		start, end int
	}{
		{name: "terminal flush exhausts budget", text: first + "\n" + second, start: 0, end: len(first)},
		{name: "boundary flush exhausts budget", text: first + "\n" + second + "\nend", start: 0, end: len(first)},
		{name: "shorter period is admitted first", text: strings.Repeat("ABC", 21) + "\n" + second, start: 64, end: 106},
	}
	a := patternAnalyzerForTest(t, "NV-MP2")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := document.Prepare(context.Background(), artifact.NewFile("input.txt", []byte(tt.text), false))
			got, err := a.Find(context.Background(), doc, 1)
			if err != nil || !got.Truncated || len(got.Matches) != 1 || got.Matches[0].Start != tt.start || got.Matches[0].End != tt.end {
				t.Fatalf("budget lost period-major evidence: %+v, %v; want [%d,%d)", got, err, tt.start, tt.end)
			}
		})
	}
}

func TestContextRepetitionCancellationKeepsEarlierRun(t *testing.T) {
	text := strings.Repeat("AB", 21) + "\n" + strings.Repeat("x", 5000)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := Result{}
	emit := check.NewMatchCollector(&got, 10).Span
	got.Truncated = repeatedContext(ctx, text, func(start, end int) bool {
		accepted := emit(start, end)
		cancel()
		return accepted
	})
	if !errors.Is(ctx.Err(), context.Canceled) || !got.Truncated || len(got.Matches) != 1 || got.Matches[0].Start != 0 || got.Matches[0].End != 42 {
		t.Fatalf("cancellation discarded prior repetition: %+v, %v", got, ctx.Err())
	}
}
