//go:build !coreonly && cgo

package scout_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/skarm/scout/report"
)

func TestIntermoduleArrayOwnership(t *testing.T) {
	scanner := nativeScanner(t)
	cases := []struct {
		name, producer, relay, supplier, consumer, patch string
		open                                             bool
	}{
		{"read only", "", "", "", "", "", false},
		{"fresh replacement", "items=[...incoming];", "", "", "", "", false},
		{"unknown replacement", "items=incoming;", "", "", "", "", true},
		{"caller escape", "observe(items);", "", "", "", "", true},
		{"aliased assignment", "publish(items=[path]);", "", "", "", "", true},
		{"shadowed logger", "const console=other;", "", "", "", "", true},
		{"changed logger", "console.info=other;", "", "", "", "", true},
		{"var redeclaration", "", "if(flag){var values;observe(values)}", "", "", "", true},
		{"imported logger patch", "", "", "", "", "console.info=other;", true},
		{"imported array check patch", "", "", "", "", "Array.isArray=other;", true},
		{"prototype patch", "", "", "", "", "Array.prototype.map=other;", true},
		{"global escape", "", "", "", "", "configure(globalThis.console);", true},
		{"logger escape", "", "", "", "", "configure(console);", true},
		{"array escape", "", "", "", "", "configure(Array);", true},
		{"overwritten array method", "", "values.map=other;", "", "", "", true},
		{"unknown observer", "", "observe(values);", "", "", "", true},
		{"argument access", "", "publish(arguments[0]);", "", "", "", true},
		{"third parameter", "", "values.some((x,i,a)=>publish(a));", "", "", "", true},
		{"stored supplier", "", "", "publish(source.read);", "", "", true},
		{"exposed object", "", "", "observe(source);", "", "", true},
		{"inherited method", "", "", "observe(source.valueOf());", "", "", true},
		{"indirect supplier", "", "", "observe(source.read());", "", "", true},
		{"late mutation", "", "", "", "observe(xs);", "", true},
		{"spread", "", "other(...more,values);", "", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{
				"hooks.ts": tc.patch + "export {};",
				"entry.ts": `import "./hooks.js";import {McpServer} from "@modelcontextprotocol/server";import {relay as start, install} from "./bridge.js";
 const server=new McpServer({});server.registerTool("batch",{},({path,incoming})=>{
 let items=[path,...incoming];
 ` + tc.producer + `
 console.info(items); install({read:()=>items, status:()=>items.length});
 return start(items,path)})`,
				"bridge.ts": `import {run} from "./worker.js";
 function check(input){return Array.isArray(input)&&input.some(x=>x!=null)}
 export function install(source){` + tc.supplier + `return ()=>check(source.read())}
 export function relay(values,path){` + tc.relay + `check(values);async function next(){await ready();return run(path,values)}return next()}`,
				"worker.ts": `import fs from "node:fs/promises";
 export function run(path,xs){` + tc.consumer + `for(const v of xs.map(x=>String(x)).sort()){fs.readFile(path+v.trim())}}`,
			}
			r := scanNativeFiles(t, scanner, files).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
			open := slices.ContainsFunc(r.Causes, func(c report.TraceCause) bool {
				return c.Location.Path == "worker.ts" && c.Location.ByteStart == strings.Index(files["worker.ts"], "v.trim()") && c.Reason == "unverified_receiver"
			})
			if len(r.FileAccess) != 1 || len(r.FileAccess[0].Sources) == 0 || open != tc.open {
				t.Error(open, r.FileAccess, r.Causes)
			}
		})
	}
}
