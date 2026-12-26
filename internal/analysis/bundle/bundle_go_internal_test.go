package bundle

import (
	"go/parser"
	"go/token"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

func TestGoBinaryTextResults(t *testing.T) {
	for _, op := range []string{"+", "==", "!=", "<"} {
		expr := "value " + op + " \"b\""
		fs := token.NewFileSet()
		root, err := parser.ParseExprFrom(fs, "sample.go", expr, 0)
		if err != nil {
			t.Fatal(err)
		}
		view, err := source.NewView(expr, []source.Span{{End: len(expr)}})
		if err != nil {
			t.Fatal(err)
		}
		b := &bundleAnalysis{ctx: t.Context()}
		p := &bundleProgram{language: language.Go, unit: document.Unit{View: view}}
		origin := &report.SourceRef{Path: "sample.txt"}
		env := map[string]bundleValue{"value": {known: true, text: "a", secret: origin, remote: origin}}
		v := b.eval(p, b.goExpr(p, fs, root, 0), env, 0)
		if b.err != nil || b.gap != nil || v.secret != origin || (v.remote == origin) != (op == "+") || v.known != (op == "+") || v.known && v.text != "ab" {
			t.Errorf("%s: text=%q known=%v remote=%v secret=%v err=%v gap=%v", op, v.text, v.known, v.remote, v.secret, b.err, b.gap)
		}
	}
}
