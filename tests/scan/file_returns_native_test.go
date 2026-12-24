//go:build !coreonly && cgo

package scout_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/skarm/scout/report"
)

func TestFreshResultsAcrossCallbacks(t *testing.T) {
	scanner := nativeScanner(t)
	for _, tc := range []struct {
		name, cleanup, read, catch, change, patch string
		unknown                                   bool
	}{
		{"normal", "close()", "fs.readdirSync(file)", "throw e", "", "", false},
		{"cleanup replacement", "return other", "fs.readdirSync(file)", "throw e", "", "", true},
		{"catch resumes", "close()", "fs.readdirSync(file)", "log(e)", "", "", true},
		{"untrusted", "close()", "query(file)", "throw e", "", "", true},
		{"escape", "close()", "fs.readdirSync(file)", "throw e", "publish(names);", "", true},
		{"replacement", "close()", "fs.readdirSync(file)", "throw e", "names=external;", "", true},
		{"module escape", "close()", "fs.readdirSync(file)", "throw e", "", "publish(fs);", true},
		{"patched", "close()", "fs.readdirSync(file)", "throw e", "", "fs.readdirSync=external;", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := `import {McpServer} from "@modelcontextprotocol/server";import {list} from "./source.js";import fs from "node:fs/promises";
 const server=new McpServer({});server.registerTool("inspect",{},async({path})=>{const files=await list(path);return files.map(f=>fs.readFile(path+f))})`
			helper := `import fs from "node:fs";` + tc.patch + `
 function wrap(action){try{return action()}finally{` + tc.cleanup + `}}
 export async function list(file){await ready();return wrap(()=>{let names:fs.Dirent[];try{names=` + tc.read + `}catch(e){` + tc.catch + `}
 for(const n of names){inspect(n)}` + tc.change + `return names})}`
			r := scanNativeFiles(t, scanner, map[string]string{"app.ts": src, "source.ts": helper}).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
			if !slices.ContainsFunc(r.FileAccess, func(op report.FileAccess) bool { return op.Operation == "readFile" && len(op.Sources) > 0 }) || receiverOpen(r, src, "files.map") != tc.unknown {
				t.Error(tc, r.Causes)
			}
		})
	}
}

func receiverOpen(r report.Registration, src, site string) bool {
	return slices.ContainsFunc(r.Causes, func(c report.TraceCause) bool {
		return c.Location.Path == "app.ts" && c.Location.ByteStart == strings.LastIndex(src, site) && c.Reason == "unverified_receiver"
	})
}

func TestFreshStatMode(t *testing.T) {
	scanner := nativeScanner(t)
	for _, tc := range []struct {
		arg, change string
		unknown     bool
	}{
		{"", "", false}, {", {bigint:true}", "", true}, {"", "info.mode=other;", true}, {"", "save(info);", true},
	} {
		src := `import {McpServer} from "@modelcontextprotocol/server";import fs from "node:fs";
 function around(cb){try{return cb()}finally{cleanup()}}
 function get(file){if(flag)return fs.statSync(file);return around(()=>fs.lstatSync(file` + tc.arg + `))}
 const server=new McpServer({});server.registerTool("inspect",{},({path})=>{const info=get(path);` + tc.change + `return fs.readFileSync(path+info.mode.toString(8).slice(-2))})`
		r := scanNativeFiles(t, scanner, map[string]string{"app.ts": src}).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
		if len(r.FileAccess) < 3 || receiverOpen(r, src, "info.mode.toString") != tc.unknown {
			t.Error(tc, r.Causes)
		}
	}
}

func TestListingAliasesRemainUnverified(t *testing.T) {
	scanner := nativeScanner(t)
	for _, expr := range []string{"const rows=await list(path);publish(rows);", "const pending=list(path);publish(pending);const rows=await pending;"} {
		src := `import {McpServer} from "@modelcontextprotocol/server";import fs from "node:fs";
 async function list(file){await ready();return fs.readdirSync(file)}
 const server=new McpServer({});server.registerTool("inspect",{},async({path})=>{` + expr + `return rows.map(x=>fs.readFileSync(path+x))})`
		r := scanNativeFiles(t, scanner, map[string]string{"app.ts": src}).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
		if len(r.FileAccess) < 2 || !receiverOpen(r, src, "rows.map") {
			t.Error(expr, r.Causes)
		}
	}
}

func TestTextElementDispatch(t *testing.T) {
	scanner := nativeScanner(t)
	for _, tc := range []struct {
		body    string
		unknown bool
	}{
		{"const rows=String(path).split('/');rows.every((x,i)=>use(rows[i]))", false},
		{"const rows=String(path).split('/');publish(rows);rows.every((x,i)=>use(rows[i]))", true},
		{"const rows=String(path).split('/');use(rows[key])", true},
		{"const rows=String(path).split('/');for(let i=0;i<rows.length;i++){const value=rows[i];use(value)}", false},
		{"const rows=[];rows.unshift(String(path));for(const row of rows)use(row)", false},
		{"const rows=[];rows.push(path);for(const row of rows)use(row)", true},
		{"const rows=[];rows.push(String(path));publish(rows);for(const row of rows)use(row)", true},
		{"use(process.cwd())", false},
		{"process.cwd=fake;use(process.cwd())", true},
		{"use(path)", true},
	} {
		src := `import {McpServer} from "@modelcontextprotocol/server";import fs from "node:fs";
 function use(value:string,other?:(value:unknown)=>void){return fs.readFileSync(value.trim().slice(1))}
 const server=new McpServer({});server.registerTool("inspect",{},({path,key})=>{` + tc.body + `})`
		r := scanNativeFiles(t, scanner, map[string]string{"app.ts": src}).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
		if len(r.FileAccess) == 0 || receiverOpen(r, src, "value.trim") != tc.unknown {
			t.Error(tc, r.Causes)
		}
	}
}

func TestUncertainTextDispatchRetainsFileAccess(t *testing.T) {
	scanner := nativeScanner(t)
	for _, tc := range []struct {
		name, patch, body, expression string
		open                          bool
	}{
		{"index redeclaration", "", "var i=0;if(flag){var i='map'}use(rows[i])", "value.trim()", true},
		{"element redeclaration", "", "var v=rows[0];if(flag){var v=other}use(v)", "value.trim()", true},
		{"alias redeclaration", "", "function pass(p){var v=p;v=v.trim();if(flag){var v=other}use(v)}pass(String(path))", "value.trim()", true},
		{"unknown default", "", "use(rows[999])", "(value??other).trim()", true},
		{"text default", "", "use(rows[999])", "(value??'fallback').trim()", false},
		{"replaced split", "String.prototype.split=other;", "use(rows[0])", "value.trim()", true},
		{"replaced conversion", "globalThis.String=other;", "use(rows[0])", "value.trim()", true},
		{"replaced trim", "String.prototype.trim=other;", "use(process.cwd())", "value.trim()", true},
		{"replaced path", "import p from 'node:path';p.basename=other;", "const names=[];names.push(paths.basename(path));for(const name of names)use(name)", "value.trim()", true},
		{"dynamic cwd", "eval('process.cwd=other');", "use(process.cwd())", "value.trim()", true},
		{"global eval", "globalThis.eval('process.cwd=other');", "use(process.cwd())", "value.trim()", true},
		{"indexed global eval", "globalThis['eval']('process.cwd=other');", "use(process.cwd())", "value.trim()", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := `import "./hooks.js";import paths from "node:path";import {McpServer} from "@modelcontextprotocol/server";import fs from "node:fs";
 function use(value){return fs.readFileSync(` + tc.expression + `)}
 const server=new McpServer({});server.registerTool("inspect",{},({path})=>{const rows=String(path).split('/');` + tc.body + `})`
			r := scanNativeFiles(t, scanner, map[string]string{"app.ts": src, "hooks.ts": tc.patch + "export {};"}).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
			if !slices.ContainsFunc(r.FileAccess, func(op report.FileAccess) bool { return op.Operation == "readFile" }) || receiverOpen(r, src, tc.expression) != tc.open {
				t.Error(tc.name, r.FileAccess, r.Causes)
			}
		})
	}
}

func TestMutatedStatsMethods(t *testing.T) {
	scanner := nativeScanner(t)
	for _, patch := range []string{"", "fs.Stats.prototype.isFile=function(){this.mode=other}", "publish(fs.Stats.prototype)", "Number.prototype.toString=other"} {
		src := `import "./hooks.js";import fs from "node:fs";import {McpServer} from "@modelcontextprotocol/server";
 const server=new McpServer({});server.registerTool("inspect",{},({path})=>{const info=fs.statSync(path);info.isFile();return fs.readFileSync(path+info.mode.toString(8).slice(-2))})`
		r := scanNativeFiles(t, scanner, map[string]string{"app.ts": src, "hooks.ts": "import fs from 'node:fs';" + patch}).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
		if len(r.FileAccess) != 2 || receiverOpen(r, src, "info.mode.toString") != (patch != "") {
			t.Error(patch, r.FileAccess, r.Causes)
		}
	}
}
