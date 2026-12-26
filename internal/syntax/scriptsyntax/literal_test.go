package scriptsyntax_test

import (
	"testing"

	"github.com/skarm/scout/internal/syntax/scriptsyntax"
)

func TestECMAScriptLiteral(t *testing.T) {
	for raw, want := range map[string]string{
		`"\U00000030"`:       "U00000030",
		`"\a"`:               "a",
		`"\x30\u0030\u{30}"`: "000",
		`'a\/b'`:             "a/b",
		`"\uD83D\uDE42"`:     "🙂",
		`"\u{1F642}"`:        "🙂",
		`"\xE9"`:             "é",
		"'a\\\r\nb'":         "ab",
		"`a\r\nb`":           "a\nb",
	} {
		if got, ok := scriptsyntax.Literal(raw); !ok || got != want {
			t.Errorf("%s: got %q, %t, want %q", raw, got, ok, want)
		}
	}
	for _, raw := range []string{`"\uD800"`, `"\u{110000}"`, `"\x3"`, `"\07"`, "`${x}`"} {
		if got, ok := scriptsyntax.Literal(raw); ok {
			t.Errorf("%s: unexpected %q", raw, got)
		}
	}
}
