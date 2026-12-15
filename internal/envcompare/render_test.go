package envcompare_test

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/skarm/scout/internal/envcompare"
	"github.com/skarm/scout/report"
)

type shortWriter struct{}

func (shortWriter) Write(data []byte) (int, error) { return len(data) / 2, nil }

func TestComparisonWriteRejectsInvalidOutput(t *testing.T) {
	comparison := envcompare.Comparison{Schema: envcompare.ComparisonSchema}
	var out bytes.Buffer
	if err := comparison.Write(&out, "unknown"); err == nil || out.Len() != 0 {
		t.Fatalf("unsupported format wrote %d bytes, error %v", out.Len(), err)
	}

	for _, format := range []report.Format{report.Text, report.Markdown, report.JSON, report.SARIF} {
		if err := comparison.Write(shortWriter{}, format); !errors.Is(err, io.ErrShortWrite) {
			t.Errorf("%s short write returned %v", format, err)
		}
		if err := comparison.Write(nil, format); err == nil {
			t.Errorf("%s accepted a nil writer", format)
		}
	}
}
