//go:build !coreonly && cgo

package scriptsyntax_test

import (
	"slices"
	"testing"

	"github.com/skarm/scout/internal/syntax/scriptsyntax"
)

func TestReachingDefinitions(t *testing.T) {
	for _, tc := range []struct {
		body string
		want []string
	}{
		{"function nested(x,y=(x=2)){use(x)}", []string{"initial", "x=2"}},
		{"function nested(x,y=(x=2),z=(x=3)){use(x)}", []string{"initial", "x=2", "x=3"}},
		{"function nested(x,y=(x=2)){x=3;use(x)}", []string{"x=3"}},
		{"function nested(x,{[x=2]:y}){use(x)}", []string{"x=2"}},
		{"const f=(x,y=(x=2))=>use(x)", []string{"initial", "x=2"}},
		{"const f=x=>{x=2;use(x)}", []string{"x=2"}},
		{"class C {run(x,y=(x=2)){use(x)}}", []string{"initial", "x=2"}},
		{"x=1;class C {value=(x=2)} use(x)", nil},
		{"class C {static=(x=2)} use(x)", nil},
		{"class C {static value=(x=1);[x=2]=0} use(x)", []string{"x=1"}},
		{"class C {static {x=1} [x=2](){} } use(x)", []string{"x=1"}},
		{"class C {static {x=1} static value=(x=2)} use(x)", []string{"x=2"}},
		{"class C {a=(x=1);b=use(x)}", []string{"x=1"}},
		{"try{if(flag)return}finally{class C {static a=(x=1);[x=2]=0}} use(x)", []string{"x=1"}},
		{"const obj = {[x=1](){}}; use(x)", []string{"x=1"}},
		{"x=1;obj?.run(x=2);use(x)", nil},
		{"x=1;flag ||= (x=2);use(x)", nil},
		{"x=1;obj.run(x=2);use(x)", []string{"x=2"}},
		{"function other(){obj?.run()} x=1;use(x)", []string{"x=1"}},
		{"try{if(flag){x=1;return}x=2}finally{cleanup()} use(x)", []string{"x=2"}},
		{"try{if(flag){x=1;throw err}x=2}finally{cleanup()} use(x)", []string{"x=2"}},
		{"try{if(flag){x=1;return}x=2}finally{use(x)}", []string{"x=1", "x=2"}},
		{"x=1;while(false){x=2} use(x)", []string{"x=1"}},
		{"x=1;const [y=(x=2)]=items; use(x)", []string{"x=1", "x=2"}},
		{"const [y=(x=2)]=(x=1,items); use(x)", []string{"x=1", "x=2"}},
		{"let y; ({y=(x=2)}=(x=1,items)); use(x)", []string{"x=1", "x=2"}},
		{"obj[x=1]=(x=2); use(x)", []string{"x=2"}},
		{"[obj[x=1]=(x=2)]=items; use(x)", []string{"x=1", "x=2"}},
		{"({a:obj[x=1]=(x=2)}=items); use(x)", []string{"x=1", "x=2"}},
		{"[[obj[x=1]]=(x=2)]=items; use(x)", []string{"x=1"}},
		{"x=1;x=2;use(x)", []string{"x=2"}},
		{"x=1;switch(v){case 0:x=2;case (x=3):use(x)}", []string{"x=2", "x=3"}},
		{"x=1;switch(v){default:use(x);break;case (x=2):break}", []string{"x=2"}},
		{"for(;;){try{x=1;break}finally{x=2}} use(x)", []string{"x=2"}},
		{"while(true){try{if(flag){x=1;continue}x=2;break}finally{cleanup()}} use(x)", []string{"x=2"}},
		{"try{try{x=1;throw err}finally{x=2}}catch(e){use(x)}", []string{"x=2"}},
		{"do{try{x=1;return}finally{x=2;break}}while(flag);use(x)", []string{"x=2"}},
	} {
		for _, lang := range []string{"javascript", "typescript"} {
			t.Run(lang+"/"+tc.body, func(t *testing.T) {
				text := "function check(){let x;" + tc.body + "}"
				tree, err := scriptsyntax.Parse(t.Context(), lang, text)
				if err != nil {
					t.Fatal(err)
				}
				var use *scriptsyntax.Node
				var writes []*scriptsyntax.Node
				var walk func(*scriptsyntax.Node)
				walk = func(n *scriptsyntax.Node) {
					if left := n.Child(scriptsyntax.FieldLeft); n.Kind == scriptsyntax.KindAssignmentExpression && left != nil && text[left.Start:left.End] == "x" {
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
				if use == nil || len(writes) == 0 {
					t.Fatal("missing use or writes")
				}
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
				if ok != (tc.want != nil) || !slices.Equal(got, tc.want) {
					t.Fatalf("got %v, want %v", got, tc.want)
				}
			})
		}
	}
}

func TestDominance(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{"function nested(x=guard()){use()}", false},
		{"function nested({[guard()]:x}){use()}", true},
		{"const obj = {[guard()](){use()}}", false},
		{"const obj = {[guard()](){}}; use()", true},
		{"class C {value=guard()} use()", false},
		{"class C {static value=guard()} use()", true},
		{"class C {[guard()]=0} use()", true},
		{"class C {static value=guard();[use()]=0}", false},
		{"class C {static value=use();[guard()]=0}", true},
		{"guard(); use()", true},
		{"if(flag){guard()} use()", false},
		{"if(flag){guard()}else{return} use()", true},
		{"flag && guard(); use()", false},
		{"const [x=guard()]=items; use()", false},
		{"const {x=guard()}=items; use()", false},
		{"const [y=use()]=guard()", true},
		{"let y; ({y=use()}=guard())", true},
		{"obj[guard()]=use()", true},
		{"[obj[guard()]=use()]=items", true},
		{"({a:obj[guard()]=use()}=items)", true},
		{"[[obj[guard()]]=use()]=items", false},
		{"const {[guard()]:y}=use()", false},
		{"switch (x) {case 1: work(); case guard(): use()}", false},
		{"switch (x) {case guard(): work(); default: use()}", true},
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
