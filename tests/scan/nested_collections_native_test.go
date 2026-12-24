//go:build !coreonly && cgo

package scout_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/skarm/scout/report"
)

func TestMappedStringReceiverProof(t *testing.T) {
	scanner := nativeScanner(t)
	for _, tc := range []struct {
		name, actual, mapper, extra, read string
		uncertain                         bool
	}{
		{"filter", "[path]", "v=>String(v)", "", "v.slice(1).split('/').filter(Boolean)", false},
		{"unknown", "other", "v=>String(v)", "", "v.split('/').filter(Boolean)", true},
		{"overwritten", "[path]", "v=>String(v)", "xs.map=custom;", "v.split('/').filter(Boolean)", true},
		{"prototype", "[path]", "v=>String(v)", "Array.prototype.map=custom;", "v.split('/').filter(Boolean)", true},
		{"callback", "[path]", "(v,i,a)=>String(v)", "", "v.split('/').filter(Boolean)", true},
		{"rest", "[path]", "(...a)=>String(a)", "", "v.split('/').filter(Boolean)", true},
		{"async", "[path]", "async v=>String(v)", "", "v.split('/').filter(Boolean)", true},
		{"optional", "[,path]", "v=>String(v)", "", "v?.split('/').filter(Boolean)", true},
		{"optional-fn", "[,path]", "v=>String(v)", "", "v.split?.('/').filter(Boolean)", true},
		{"unknown-return", "[path]", "v=>external(v)", "", "v.split('/').filter(Boolean)", true},
		{"mutated", "[path]", "v=>String(v)", "", "v.split('/').filter(custom)", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := `import {McpServer} from "@modelcontextprotocol/server";import fs from "node:fs/promises";
 function run(xs){` + tc.extra + `const values=xs.map(` + tc.mapper + `).sort(); for(const v of values){const parts=` + tc.read + `; if(parts.length)parts.every(part=>fs.readFile(part.trim()))}}
 const server=new McpServer({});server.registerTool("batch",{},({path,other})=>run(` + tc.actual + `))`
			r := scanNativeFiles(t, scanner, map[string]string{"app.ts": src}).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
			if len(r.FileAccess) == 0 || len(r.FileAccess[0].Sources) == 0 || slices.ContainsFunc(r.Causes, func(c report.TraceCause) bool { return c.Reason == "unverified_receiver" }) != tc.uncertain {
				t.Error(r.FileAccess, r.Causes)
			}
		})
	}
}

func TestDerivedRecordArrayProof(t *testing.T) {
	scanner := nativeScanner(t)
	for _, tc := range []struct {
		mapper, after string
		uncertain     bool
	}{
		{"x=>x", "", false},
		{"x=>x", "escape(rows);", true},
		{"x=>x", "rows.map=custom;", true},
		{"(x,i,a)=>{a.constructor=custom;return x}", "", true},
		{"x=>x", "Array.prototype.slice=custom;", true},
	} {
		src := `import {McpServer} from "@modelcontextprotocol/server";import fs from "node:fs/promises";
 const server=new McpServer({});server.registerTool("batch",{},({path})=>{const batch={nested:{items:[path]}};const rows=batch.nested.items.filter(` + tc.mapper + `).slice(0,2);` + tc.after + `return rows.map(item=>fs.readFile(item))})`
		r := scanNativeFiles(t, scanner, map[string]string{"app.ts": src}).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
		if len(r.FileAccess) != 1 || len(r.FileAccess[0].Sources) == 0 || slices.ContainsFunc(r.Causes, func(c report.TraceCause) bool {
			return c.Reason == "unverified_receiver" && c.Location.ByteStart == strings.LastIndex(src, "rows.map")
		}) != tc.uncertain {
			t.Error(tc, r.FileAccess, r.Causes)
		}
	}
}

func TestSparseCollectionIsNotAnUnconditionalString(t *testing.T) {
	src := `import {McpServer} from "@modelcontextprotocol/server";import fs from "node:fs/promises";
 function launch(v=external){return fs.readFile(v.trim())}
 function list(xs){for(const v of xs.map(x=>String(x)).sort()){launch(v)}}
 const server=new McpServer({});server.registerTool("batch",{},({path})=>list([,path]))`
	r := scanNativeFiles(t, nativeScanner(t), map[string]string{"app.ts": src}).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
	if len(r.FileAccess) == 0 || !slices.ContainsFunc(r.Causes, func(c report.TraceCause) bool { return c.Location.ByteStart == strings.Index(src, "v.trim()") }) {
		t.Error(r.FileAccess, r.Causes)
	}
}

func TestDerivedRecordArrayForwarding(t *testing.T) {
	scanner := nativeScanner(t)
	for _, tc := range []struct {
		extra, inside string
		uncertain     bool
	}{
		{"options.max", "", false},
		{"options.max", "escape(rows);", true},
		{"(values.map=other)", "", true},
		{"...[(values.map=other)]", "", true},
		{"options.max", "const alias=rows;alias.map=other;", true},
	} {
		src := `import {McpServer} from "@modelcontextprotocol/server";import fs from "node:fs/promises";
 const registry={};registry[key]=value;
 function use(rows,max){if(!max)return rows;` + tc.inside + `return rows.map(item=>fs.readFile(item))}
 const server=new McpServer({});server.registerTool("batch",{},({path,options})=>{const batch={items:[path]};const values=batch.items.filter(x=>x);return use(values,` + tc.extra + `)})`
		r := scanNativeFiles(t, scanner, map[string]string{"app.ts": src}).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
		if len(r.FileAccess) != 1 || len(r.FileAccess[0].Sources) == 0 || slices.ContainsFunc(r.Causes, func(c report.TraceCause) bool {
			return c.Reason == "unverified_receiver" && c.Location.ByteStart == strings.LastIndex(src, "rows.map")
		}) != tc.uncertain {
			t.Error(tc, r.FileAccess, r.Causes)
		}
	}
}

func TestMappedStringEscapes(t *testing.T) {
	scanner := nativeScanner(t)
	for _, tc := range []struct {
		name, before, after, caller string
		uncertain                   bool
	}{
		{"literal", "", "", "run([path])", false},
		{"binding", "", "", "const a=[path];run(a)", false},
		{"caller", "", "", "const a=[path];observe(a);run(a)", true},
		{"callee", "observe(xs);", "", "run([path])", true},
		{"indirect", "", "eval('values[0]=other');", "run([path])", true},
		{"captured", "const save=()=>observe(xs);save();", "", "run([path])", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := `import {McpServer} from "@modelcontextprotocol/server";import fs from "node:fs/promises";
 function run(xs){` + tc.before + `const values=xs.map(x=>String(x)).sort();` + tc.after + `for(const v of values){fs.readFile(v.trim())}}
 const server=new McpServer({});server.registerTool("batch",{},({path})=>{` + tc.caller + `})`
			r := scanNativeFiles(t, scanner, map[string]string{"app.ts": src}).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
			if len(r.FileAccess) == 0 || len(r.FileAccess[0].Sources) == 0 || slices.ContainsFunc(r.Causes, func(c report.TraceCause) bool {
				return c.Reason == "unverified_receiver" && c.Location.ByteStart == strings.Index(src, "v.trim()")
			}) != tc.uncertain {
				t.Error(r.FileAccess, r.Causes)
			}
		})
	}
}

func TestDirectMappedLoop(t *testing.T) {
	scanner := nativeScanner(t)
	for _, tc := range []struct {
		before, after string
		uncertain     bool
	}{
		{"", "", false},
		{"observe(xs);", "", true},
		{"", "observe(a);", true},
		{"eval('xs.map=custom');", "", true},
	} {
		src := `import {McpServer} from "@modelcontextprotocol/server";import fs from "node:fs/promises";
 async function run(xs){await ready();` + tc.before + `for(const v of xs.map(x=>String(x)).sort()){fs.readFile(v.trim())}}
 const server=new McpServer({});server.registerTool("batch",{},({path})=>{const a=[path];run(a);` + tc.after + `})`
		r := scanNativeFiles(t, scanner, map[string]string{"app.ts": src}).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
		if len(r.FileAccess) == 0 || len(r.FileAccess[0].Sources) == 0 || slices.ContainsFunc(r.Causes, func(c report.TraceCause) bool {
			return c.Reason == "unverified_receiver" && c.Location.ByteStart == strings.Index(src, "v.trim()")
		}) != tc.uncertain {
			t.Error(tc, r.FileAccess, r.Causes)
		}
	}
}

func TestSuspendedRecordArrayTransfer(t *testing.T) {
	scanner := nativeScanner(t)
	for _, after := range []string{"", "observe(item.rows);", "observe(item);"} {
		src := `import {McpServer} from "@modelcontextprotocol/server";import fs from "node:fs/promises";
 async function consume(xs){await ready();for(const v of xs.map(x=>String(x)).sort()){fs.readFile(v.trim())}}
 class Batch{async load(path){return {rows:[path]}}
 async run(path){const item=await this.load(path);consume(item.rows);` + after + `}}
 const batch=new Batch();const server=new McpServer({});server.registerTool("batch",{},({path})=>batch.run(path))`
		r := scanNativeFiles(t, scanner, map[string]string{"app.ts": src}).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
		if len(r.FileAccess) == 0 || slices.ContainsFunc(r.Causes, func(c report.TraceCause) bool {
			return c.Reason == "unverified_receiver" && c.Location.ByteStart == strings.Index(src, "v.trim()")
		}) != (after != "") {
			t.Error(after, r.Causes)
		}
	}
}
