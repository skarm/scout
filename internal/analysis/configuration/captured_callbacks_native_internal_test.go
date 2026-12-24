//go:build !coreonly && cgo

package configuration

import (
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/report"
)

func TestCrossModuleCapturedCallback(t *testing.T) {
	files := []artifact.File{
		artifact.NewFile("factory.ts", []byte(`export function build(mode, opts={}){return function handle(input){opts.onFailure?.(input.path)}}`), false),
		artifact.NewFile("entry.ts", []byte(`
 import { build as create } from "./factory.js"
 import fs from "node:fs"
 create(1,{onFailure: path=>fs.readFileSync(path)})
 create(2,unknown)
 create(3,{onFailure: path=>fs.writeFileSync(path,"data"),...extra})
 function other(create){create(4,{onFailure:path=>fs.unlinkSync(path)})}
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
	s := graph.modules[graph.addresses["factory.ts"]]
	handler := s.scopes[s.calls[0]].boundary
	tool := &report.Registration{}
	x := fsTrace{tool: tool, graph: &graph, left: 100000, visited: map[visit]bool{}}
	x.solve(handlerLink{s: s, fn: handler})
	if len(tool.FileAccess) != 2 || tool.FileAccess[0].Operation != "readFile" || tool.FileAccess[1].Operation != "writeFile" {
		t.Fatalf("unexpected accesses %+v, causes=%+v", tool.FileAccess, tool.Causes)
	}
	for _, op := range tool.FileAccess {
		if len(op.Via) != 2 || op.Via[0].Path != "entry.ts" || op.Via[1].Path != "factory.ts" || op.ParameterSHA256 != identifierHash("path") {
			t.Fatalf("lost binding or route %+v", op)
		}
	}
	seen := map[string]bool{}
	for _, cause := range tool.Causes {
		seen[cause.Reason] = true
	}
	if !seen["parameter_receiver"] || !seen["callback_target"] {
		t.Fatalf("lost unknown alternative: %v", seen)
	}
}
