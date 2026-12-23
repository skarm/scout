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

func TestDominance(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{"guard(); use()", true},
		{"if(flag){guard()} use()", false},
		{"if(flag){guard()}else{return} use()", true},
		{"flag && guard(); use()", false},
		{"flag ||= guard(); use()", false},
		{"obj?.run(guard());use()", false},
		{"outer:while(true){while(true){if(flag) break outer;break}guard();break}use()", false},
		{"while(flag){guard()} use()", false},
		{"do{guard()}while(flag); use()", true},
		{"for(;;){if(flag) break; guard()} use()", false},
		{"try{work();guard()}catch(e){} use()", false},
		{"try{if(flag)return;guard()}finally{use()}", false},
		{"try{if(flag)return}finally{guard();use()}", true},
		{"for(;;){try{break}finally{guard()}} use()", true},
		{"guard(); return; use()", false},
		{"guard(); function inner(){use()}", false},
	} {
		t.Run(tc.body, func(t *testing.T) {
			text := "function run(){" + tc.body + "}"
			tree, err := scriptsyntax.Parse(t.Context(), "typescript", text)
			if err != nil {
				t.Fatal(err)
			}
			var check, use *scriptsyntax.Node
			var walk func(*scriptsyntax.Node)
			walk = func(n *scriptsyntax.Node) {
				if n.Kind == scriptsyntax.KindCallExpression {
					switch text[n.Start:n.End] {
					case "guard()":
						check = n
					case "use()":
						use = n
					}
				}
				for _, c := range n.Children {
					walk(c)
				}
			}
			walk(tree.Root)
			if check == nil || use == nil {
				t.Fatal("missing call")
			}
			budget := true
			flow := scriptsyntax.NewFlow(tree.Root, func() bool { return budget })
			if got := flow.Dominates(check, use); got != tc.want {
				t.Fatalf("dominance %v, want %v", got, tc.want)
			}
			budget = false
			if flow.Dominates(check, use) {
				t.Fatal("accepted after budget exhaustion")
			}
		})
	}
}
