package supplychain

import (
	"testing"

	"github.com/skarm/scout/internal/syntax/source"
)

func TestRequirementsSourceSpanWithBOM(t *testing.T) {
	const line = "--index-url https://private.invalid\r\n"
	const data = "\ufeff" + line + "lib==1\n"
	var spans []source.Span
	err := sourceTextDeclarations(t.Context(), "requirements.txt", data, func(span source.Span) { spans = append(spans, span) })
	if err != nil || len(spans) != 1 || data[spans[0].Start:spans[0].End] != line {
		t.Fatal(err, spans)
	}
}
