//go:build !coreonly && cgo

package scriptsyntax_test

import (
	"slices"
	"testing"

	"github.com/skarm/scout/internal/syntax/scriptsyntax"
)

func TestFinallyContinuations(t *testing.T) {
	for _, tc := range []struct {
		body string
		want []string
	}{
		{"try{if(flag){x=1;return}x=2}finally{cleanup()} use(x)", []string{"x=2"}},
		{"try{if(flag){x=1;throw err}x=2}finally{cleanup()} use(x)", []string{"x=2"}},
		{"try{if(flag){x=1;return}x=2}finally{use(x)}", []string{"x=1", "x=2"}},
		{"x=1;while(false){x=2} use(x)", []string{"x=1"}},
		{"for(;;){try{x=1;break}finally{x=2}} use(x)", []string{"x=2"}},
		{"while(true){try{if(flag){x=1;continue}x=2;break}finally{cleanup()}} use(x)", []string{"x=2"}},
		{"try{try{x=1;throw err}finally{x=2}}catch(e){use(x)}", []string{"x=2"}},
		{"do{try{x=1;return}finally{x=2;break}}while(flag);use(x)", []string{"x=2"}},
	} {
		t.Run(tc.body, func(t *testing.T) {
			text := "function check(){let x;" + tc.body + "}"
			tree, err := scriptsyntax.Parse(t.Context(), "typescript", text)
			if err != nil {
				t.Fatal(err)
			}
			var use *scriptsyntax.Node
			var writes []*scriptsyntax.Node
			var walk func(*scriptsyntax.Node)
			walk = func(n *scriptsyntax.Node) {
				if n.Kind == scriptsyntax.KindAssignmentExpression {
					writes = append(writes, n)
				}
				if n.Kind == scriptsyntax.KindCallExpression && text[n.Start:n.End] == "use(x)" {
					use = n
				}
				for _, child := range n.Children {
					walk(child)
				}
			}
			walk(tree.Root)
			flow := scriptsyntax.NewFlow(tree.Root, func() bool { return true })
			defs, ok := flow.Reaching(use, writes)
			var got []string
			for _, d := range defs {
				if d == nil {
					got = append(got, "initial")
				} else {
					got = append(got, text[d.Start:d.End])
				}
			}
			slices.Sort(got)
			if !ok || !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
