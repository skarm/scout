//go:build !coreonly && cgo

package configuration

import (
	"slices"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"

	"github.com/skarm/scout/report"
)

func TestDefaultCallbackDispatch(t *testing.T) {
	for _, tc := range []struct {
		call                     string
		fallback, other, unknown bool
	}{
		{"run()", true, false, false},
		{"run(undefined)", true, false, false},
		{"run(other)", false, true, false},
		{"run(null)", false, false, true},
		{"run(flag?other:undefined)", true, true, false},
		{"run(flag?other:external)", true, true, true},
		{"run(external)", true, false, true},
		{"wrapper()", true, false, false},
		{"wrapper(other)", false, true, false},
		{"wrapper(flag?other:undefined)", true, true, false},
		{"wrapper(external)", true, false, true},
		{"wrapper(...external)", true, false, true},
		{"{const undefined=other;run(undefined)}", false, true, false},
		{"changed()", true, true, false},
		{"paramChange(undefined,external)", true, true, false},
		{"shadowed()", false, true, false},
		{"wrapper(undefined);wrapper(external)", true, false, true},
		{"wrapper(external);wrapper(undefined)", true, false, true},
		{"[1].map(run)", true, false, true},
	} {
		t.Run(tc.call, func(t *testing.T) {
			s, _ := mutationScript(t, `
 import fs from "node:fs"
 function fallback(){ fs.readFileSync("input") }
 function other(){ fs.writeFileSync("output","text") }
 function run(cb=fallback){ cb() }
 function changed(cb=fallback){ if(flag)cb=other;cb() }
 function paramChange(cb=fallback,x=(cb=other)){ cb() }
 function shadowed(cb=fallback){ { const cb=other;cb() } }
 function wrapper(cb?:()=>void){ run(cb) }
 function entry(){ `+tc.call+` }`)
			tool := &report.Registration{}
			x := fsTrace{tool: tool, graph: &fsGraph{}, left: 100000, visited: map[visit]bool{}}
			x.solve(handlerLink{s: s, fn: s.scopes[s.root].values["entry"]})
			var read, write, unknown bool
			for _, op := range tool.FileAccess {
				read = read || op.Operation == "readFile"
				write = write || op.Operation == "writeFile"
			}
			for _, cause := range tool.Causes {
				unknown = unknown || cause.Reason == "callback_target"
			}
			if read != tc.fallback || write != tc.other || unknown != tc.unknown {
				t.Fatalf("default=%v other=%v unknown=%v causes=%+v", read, write, unknown, tool.Causes)
			}
		})
	}
}

func TestJSDefaultParameterOwner(t *testing.T) {
	text := `function task(cb=()=>42){return cb()}`
	d := document.Prepare(t.Context(), artifact.NewFile("task.js", []byte(text), false))
	for _, u := range d.Units() {
		tree, ok := u.Tree.(scriptsyntax.Tree)
		if !ok || tree.Root == nil {
			continue
		}
		s := &script{ctx: t.Context(), d: d, u: u, r: &Registrations{}, root: tree.Root, left: 100000, scopes: map[*jsNode]*scope{}, imports: map[*jsNode]string{}, inParams: map[*jsNode]bool{}}
		s.index(s.root, nil)
		task := s.scopes[s.root].values["task"]
		f := &frame{x: &fsTrace{left: 1000}, s: s, vars: map[string]string{}, callbacks: map[callbackBinding]callback{}}
		f.parameters(task, nil, nil, []*jsNode{}, nil)
		cb, bound := f.callbackBinding(s.calls[0].Child("function"))
		if !bound || cb.unknown || cb.undefined || len(cb.targets) != 1 || cb.targets[0].fn.Kind != "arrow_function" {
			t.Fatalf("default callback unavailable: %+v", cb)
		}
		return
	}
	t.Fatal("missing javascript tree")
}

func TestDefaultArgumentEffects(t *testing.T) {
	for _, tc := range []struct {
		call    string
		read    bool
		sources []string
	}{
		{"run(input.primary)", true, []string{"primary"}},
		{"run(input.primary,undefined,undefined)", true, []string{"primary"}},
		{"run(input.primary,void 0,void 0)", true, []string{"primary"}},
		{"run(input.primary,null,'literal')", false, nil},
		{"run(input.primary,new Date(),!flag)", false, nil},
		{"run(input.primary,input.secondary,input.secondary)", true, []string{"primary", "secondary"}},
		{"run(input.primary,flag?undefined:null,flag?input.secondary:undefined)", true, []string{"primary", "secondary"}},
	} {
		t.Run(tc.call, func(t *testing.T) {
			s, _ := mutationScript(t, `
 import fs from "node:fs/promises"
 function run(p,q=fs.readFile(p),r=p){ fs.writeFile(r,"data") }
 function entry(input){ `+tc.call+` }`)
			tool := &report.Registration{}
			x := fsTrace{tool: tool, graph: &fsGraph{}, left: 100000, visited: map[visit]bool{}}
			x.solve(handlerLink{s: s, fn: s.scopes[s.root].values["entry"]})
			var read, write bool
			for _, op := range tool.FileAccess {
				switch op.Operation {
				case "readFile":
					read = true
					if op.ParameterSHA256 != identifierHash("primary") {
						t.Fatal("lost initializer origin")
					}
				case "writeFile":
					write = true
					if len(op.Sources) != len(tc.sources) {
						t.Fatalf("sources %v, want %v", op.Sources, tc.sources)
					}
					for _, src := range tc.sources {
						if !slices.Contains(op.Sources, identifierHash(src)) {
							t.Fatalf("missing source %q", src)
						}
					}
				}
			}
			if read != tc.read || !write {
				t.Fatalf("read %t write %t", read, write)
			}
		})
	}
}
