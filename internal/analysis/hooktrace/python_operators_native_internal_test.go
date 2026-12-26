//go:build !coreonly && cgo

package hooktrace

import (
	"strings"
	"testing"

	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/language"
)

func TestIsolatedPythonOperators(t *testing.T) {
	const read = `import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    text = stream.read(20)
    if stream.read(1):
        text += "..."
print(json.dumps("prefix" + text))
`
	const date = `from datetime import datetime, timedelta
print((datetime.utcnow() - timedelta(days=1)).strftime("%Y"))
`
	options := frontend.DefaultOptions()
	options.Python = true
	for _, tc := range []struct {
		program string
		argc    int
		known   bool
	}{
		{read, 1, true},
		{strings.Replace(read, "+=", "-=", 1), 1, false},
		{strings.Replace(read, "+ text", "* text", 1), 1, false},
		{date, 0, true},
		{strings.Replace(date, " - ", " + ", 1), 0, true},
		{strings.Replace(date, " - ", " * ", 1), 0, false},
	} {
		tree, err := frontend.Parse(t.Context(), options, language.Python, tc.program)
		if err != nil {
			t.Fatal(err)
		}
		if knownIsolatedPythonTree(tree.AST, tc.program, tc.argc) != tc.known {
			t.Errorf("want known=%v for %q", tc.known, tc.program)
		}
	}
}
