//go:build !coreonly && cgo

package configuration

import (
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/report"
)

func TestCapturedFactoryInstances(t *testing.T) {
	files := []artifact.File{
		artifact.NewFile("factory.ts", []byte(`import {Store} from "./store.js"
 export function build(store=new Store()){return (input)=>store.save(input.path)}`), false),
		artifact.NewFile("store.ts", []byte(`export class Store {save(value){this.values.push(value)}}`), false),
		artifact.NewFile("entry.ts", []byte(`
 import { build as create } from "./factory.js"
 import { Store as State } from "./store.js"
 const items=new State()
 create(items)
 create(flag?new State():external)
 create(new Missing())
 function shadow(create){create(new State())}
 `), false),
	}
	docs := document.PrepareAll(t.Context(), files)
	graph := fsGraph{addresses: document.CapturedAddresses(docs, report.ExtractionReport{}), modules: map[document.Address]*script{}}
	for _, d := range docs {
		for _, u := range d.Units() {
			tree, ok := u.Tree.(scriptsyntax.Tree)
			if !ok || tree.Root == nil {
				continue
			}
			s := &script{ctx: t.Context(), d: d, u: u, r: &Registrations{}, root: tree.Root, left: 100000, scopes: map[*jsNode]*scope{}, imports: map[*jsNode]string{}, inParams: map[*jsNode]bool{}}
			s.index(s.root, nil)
			graph.modules[graph.addresses[d.Artifact().Metadata().Path]] = s
		}
	}
	short := frame{x: &fsTrace{graph: &graph, left: len(graph.addresses) + 1}}
	short.indexFactories()
	if graph.factories != nil {
		t.Fatal("published incomplete factory index")
	}
	s := graph.modules[graph.addresses["factory.ts"]]
	handler := s.scopes[s.calls[0]].boundary
	tool := &report.Registration{}
	x := fsTrace{tool: tool, graph: &graph, left: 100000, visited: map[visit]bool{}}
	x.solve(handlerLink{s: s, fn: handler})
	seen := map[report.SourceRef]bool{}
	locations := map[string]int{}
	for _, effect := range tool.Effects {
		if effect.Allocation == nil || effect.Location.Path != "store.ts" || effect.Operation != "push" || len(effect.Parameters) != 1 || effect.Parameters[0] != identifierHash("path") {
			t.Fatalf("invalid effect %+v", effect)
		}
		seen[*effect.Allocation] = true
		locations[effect.Allocation.Path]++
	}
	if len(seen) != 3 || locations["factory.ts"] != 1 || locations["entry.ts"] != 2 {
		t.Fatalf("lost allocations %+v; causes %+v", seen, tool.Causes)
	}
	causes := map[string]bool{}
	for _, cause := range tool.Causes {
		causes[cause.Reason] = true
	}
	if !causes["method_target"] || !causes["parameter_receiver"] || !causes["callback_target"] {
		t.Fatalf("lost uncertainty %v", causes)
	}
}
