package envcompare

import (
	"bytes"
	"strings"
	"testing"

	"github.com/skarm/scout/report"
)

func BenchmarkMarkdownDelimiters(b *testing.B) {
	input := strings.Repeat("`", 2048)
	var out bytes.Buffer
	b.ReportAllocs()
	for b.Loop() {
		out.Reset()
		writeSourceExcerpt(&out, input+"\n", report.Markdown)
		quoteSnapshotPath(input, report.Markdown)
	}
}

func TestMarkdownDelimiterLength(t *testing.T) {
	for _, tc := range []struct {
		input string
		run   int
	}{
		{"plain", 0}, {"`a`", 1}, {"``b```c`", 3}, {strings.Repeat("`", 2048), 2048},
	} {
		var out bytes.Buffer
		writeSourceExcerpt(&out, tc.input+"\n", report.Markdown)
		fence := strings.Repeat("`", max(3, tc.run+1))
		if out.String() != fence+"text\n"+tc.input+"\n"+fence+"\n\n" {
			t.Errorf("incorrect block fence for run of %d", tc.run)
		}
		span := strings.Repeat("`", tc.run+1)
		if quoteSnapshotPath(tc.input, report.Markdown) != span+"\""+tc.input+"\""+span {
			t.Errorf("incorrect inline delimiter for run of %d", tc.run)
		}
	}
}
