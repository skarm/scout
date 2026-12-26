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

func TestRequirementsInlineSourceComments(t *testing.T) {
	const line = "--find-links https://packages.invalid/files#links  # index\n"
	const data = "requests==2.32.0  # example --index-url https://example.invalid\n" +
		"sample @ https://example.invalid/a#sha256=abc\t# --extra-index-url ignored\n" +
		"other==1 # continued\\\n--index-url ignored\n" +
		"--no-index \\\n" + line
	var spans []source.Span
	err := sourceTextDeclarations(t.Context(), "requirements-dev.txt", data, func(span source.Span) { spans = append(spans, span) })
	if err != nil || len(spans) != 1 || data[spans[0].Start:spans[0].End] != line {
		t.Fatal(err, spans)
	}
}

func TestRequirementsSourceArguments(t *testing.T) {
	for _, tc := range []struct {
		line string
		want bool
	}{
		{"-ihttps://private.invalid/simple", true},
		{"-i\thttps://private.invalid/simple", true},
		{"-f/dir", true},
		{"-f ./links", true},
		{"--no-index -f/dir", true},
		{"--index-url https://private.invalid/simple", true},
		{"--extra-index-url=https://private.invalid/simple", true},
		{"--no-index\t--find-links=./links # note", true},
		{"sample @ https://example.invalid/file#--index-url", false},
		{"sample @ https://example.invalid/file#--find-links", false},
		{"sample @ https://example.invalid/--extra-index-url=other", false},
		{"--index-url-suffix", false},
		{"sample==1 # -ihttps://private.invalid/simple", false},
	} {
		text := "\ufeff" + tc.line + "\r\nsample==1.2.3\n"
		var spans []source.Span
		err := sourceTextDeclarations(t.Context(), "requirements.txt", text, func(span source.Span) { spans = append(spans, span) })
		if err != nil || tc.want && (len(spans) != 1 || text[spans[0].Start:spans[0].End] != tc.line+"\r\n") || !tc.want && len(spans) != 0 {
			t.Errorf("%q: want source=%t, spans=%v, err=%v", tc.line, tc.want, spans, err)
		}
	}
}
