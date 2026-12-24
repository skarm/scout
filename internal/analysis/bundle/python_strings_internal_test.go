//go:build !coreonly && cgo

package bundle

import (
	"strings"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/report"
)

func TestPythonJoinedText(t *testing.T) {
	for _, tc := range []struct {
		expr, want string
		exact      bool
	}{
		{`"-".join(["a","b",""])`, "a-b-", true},
		{`"".join(("py","thon"))`, "python", true},
		{`" ".join([])`, "", true},
		{`sep.join(["x","y"])`, "x/y", true},
		{`"".join([unknown,"y"])`, "", false},
		{`"".join([42])`, "", false},
		{`"".join([b"x"])`, "", false},
		{`" ".join(parts=[]) `, "", false},
		{`unknown.join(["a","b"])`, "", false},
		{`" ".join([huge,"b"])`, "", false},
		{`" ".join(["a",*unknown])`, "", false},
	} {
		b, p, n := pythonExpressionFixture(t, tc.expr)
		p.file = "test.py"
		b.docs = map[string]document.File{p.file: document.Prepare(t.Context(), artifact.NewFile(p.file, []byte(tc.expr), false))}
		got := b.eval(p, n, map[string]bundleValue{"sep": {known: true, text: "/"}, "huge": {known: true, text: strings.Repeat("x", maxBundleConcatBytes)}}, 0)
		if b.err != nil || b.gap != nil || got.known != tc.exact || got.text != tc.want {
			t.Errorf("%s: %q, known=%t, err=%v gap=%v", tc.expr, got.text, got.known, b.err, b.gap)
		}
	}
}

func TestPythonTemplatePrefixes(t *testing.T) {
	for expr, want := range map[string]string{
		`f"--name={value}"`:    "--name=",
		`f"{value}-name"`:      "",
		`fr"dir\{value}"`:      `dir\`,
		`F"""a{{b}}{value}"""`: "a{b}",
		`f"\x2d{value}"`:       "",
	} {
		b, p, n := pythonExpressionFixture(t, expr)
		origin := &report.SourceRef{Path: "source"}
		got := b.eval(p, n, map[string]bundleValue{"value": {secret: origin}}, 0)
		if b.err != nil || got.known || got.literalPrefix != want || got.secret != origin {
			t.Fatalf("%s: %q, known=%t secret=%v err=%v", expr, got.literalPrefix, got.known, got.secret, b.err)
		}
		if want != "" && (plainArguments([]bundleValue{got}) || sameScalar(got, bundleValue{secret: origin}) || b.joinReturn(got, bundleValue{secret: origin}).literalPrefix != "") {
			t.Fatalf("prefix survived incompatible return or was lost in cache comparison: %s", expr)
		}
	}
}

func TestPythonJoinUnknownRetainsSources(t *testing.T) {
	const expr = `",".join([value, "suffix"])`
	b, p, n := pythonExpressionFixture(t, expr)
	p.file = "test.py"
	b.docs = map[string]document.File{p.file: document.Prepare(t.Context(), artifact.NewFile(p.file, []byte(expr), false))}
	origin := &report.SourceRef{Path: "source"}
	got := b.eval(p, n, map[string]bundleValue{"value": {secret: origin, remote: origin, remoteKind: 2}}, 0)
	if b.err != nil || b.gap != nil || got.known || got.secret != origin || got.remote != origin || got.remoteKind != 2 || got.items != nil {
		t.Fatalf("join discarded sources or asserted exact result: %+v, %v, %v", got, b.err, b.gap)
	}
}
