//go:build !coreonly && cgo

package signatures_test

import (
	"strings"
	"testing"

	"github.com/skarm/scout/internal/signatures"
)

func TestQualityPartialExcluded(t *testing.T) {
	text := ""
	o := signatures.DefaultOptions()
	o.Enabled = true
	o.ExtraRules = []byte("rule empty { condition: filesize == 0 }")
	c := signatures.Case{ID: "empty", Text: &text, Expected: []signatures.Match{{Rule: "empty", Spans: []signatures.Span{{}}}}}
	if q, err := signatures.Evaluate(t.Context(), o, []signatures.Case{c}); err != nil || !q.Passed {
		t.Fatal(err, q)
	}
	o.ExtraRules = []byte(`rule many { strings: $s="example" condition:$s }`)
	run := func(n int) signatures.Quality {
		data := strings.Repeat("example ", n)
		q, err := signatures.Evaluate(t.Context(), o, []signatures.Case{{ID: "many", Text: &data, Expected: []signatures.Match{{Rule: "many"}}}})
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	a, b := run(8), run(9)
	if len(signatures.CompareQuality(a, b).Changed) != 1 || !a.Passed || b.Passed || b.Incomplete != 1 || b.Scores.TP != 0 {
		t.Fatal(a, b)
	}
}
