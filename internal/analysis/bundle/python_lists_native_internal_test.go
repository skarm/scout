//go:build !coreonly && cgo

package bundle

import (
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/source"
)

func TestPythonListAlternatives(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		words      []string
		open       bool
	}{
		{"exact", "alias += ['status']", []string{"vcs", "status"}, false},
		{"optional", "if condition:\n    alias += ['extra']\ncmd += ['last']", []string{"vcs"}, true},
		{"splat", "alias += ['read',*unknown]\ncmd = [*cmd, 'last']", []string{"vcs", "read"}, true},
		{"branches", "if condition:\n    cmd += ['read']\nelse:\n    alias += ['read','more']", []string{"vcs", "read"}, true},
		{"overwrite", "if condition:\n    alias *= 0", nil, true},
		{"ambiguous alias", "if condition:\n    alias=[]\nalias+=external", nil, true},
		{"predicate mutation", "if cmd.pop():\n    pass\nelse:\n    result=[*cmd]\ncmd=result", nil, true},
		{"same length", "if condition:\n    alias+=['status']\nelse:\n    cmd+=['status']", []string{"vcs", "status"}, false},
		{"non-add", "alias *= 0", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := "cmd=['vcs']\nalias=cmd\n" + tc.body + "\n"
			o := frontend.DefaultOptions()
			o.Python = true
			r, err := frontend.Parse(t.Context(), o, language.Python, text)
			if err != nil {
				t.Fatal(err)
			}
			view, err := source.NewView(text, []source.Span{{End: len(text)}})
			if err != nil {
				t.Fatal(err)
			}
			doc := document.Prepare(t.Context(), artifact.NewFile("test.py", []byte(text), false))
			b := &bundleAnalysis{python: &PythonEffects{}, ctx: t.Context(), docs: map[string]document.File{"test.py": doc}}
			p := &bundleProgram{file: "test.py", language: language.Python, unit: document.Unit{View: view}}
			env := map[string]bundleValue{"result": {unbound: true}}
			b.evalBlock(p, b.pythonNodes(p, r.AST.List(frontend.Body), 0), env, 0)
			if b.err != nil {
				t.Fatal(b.err)
			}
			v := env["cmd"].currentList()
			words := v.items
			if words == nil {
				words = v.argvPrefix
			}
			if (v.items == nil) != tc.open || len(words) != len(tc.words) {
				t.Fatalf("open=%v, length=%d", v.items == nil, len(words))
			}
			for i, w := range words {
				if !w.known || w.text != tc.words[i] {
					t.Fatalf("word %d = %q", i, w.text)
				}
			}
		})
	}
}

func TestPythonCallSplat(t *testing.T) {
	for _, tc := range []struct {
		expr   string
		expand bool
	}{
		{"helper(*['one','two'], key='three')", true},
		{"helper(*['one', *external], key='three')", false},
		{"helper(**['one','two'], key='three')", false},
	} {
		b, p, n := pythonExpressionFixture(t, tc.expr)
		_, args := b.evalCallArguments(p, n, map[string]bundleValue{}, 0)
		names, values := b.expandPythonArguments(n, args)
		if tc.expand {
			if len(names) != 3 || names[0] != "" || names[1] != "" || names[2] != "key" || len(values) != 3 || values[0].text != "one" || values[1].text != "two" || values[2].text != "three" {
				t.Fatalf("incorrect argument expansion: %v", names)
			}
		} else if len(names) != 2 || names[0] != "*" || names[1] != "key" {
			t.Fatalf("unresolved expansion lost for %s", tc.expr)
		}
	}
}

func TestPossibleListAliasesPreserveVersions(t *testing.T) {
	var ids [8]listIdentity
	for i := range ids {
		ids[i].writes = i
	}
	for width := 1; width < len(ids); width *= 2 {
		for i := 0; i < len(ids); i += 2 * width {
			ids[i].shareWrites(&ids[i+width])
		}
	}
	for i := range ids {
		if got := ids[i].version(); got != i {
			t.Fatalf("joined version %d = %d", i, got)
		}
	}
	for i := range ids {
		bundleValue{listID: &ids[i]}.invalidateList()
		for j := range ids {
			if got := ids[j].version(); got != j+i+1 {
				t.Fatalf("after write %d, version %d = %d", i, j, got)
			}
		}
	}
}
