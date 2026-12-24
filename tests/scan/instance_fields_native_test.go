//go:build !coreonly && cgo

package scout_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/skarm/scout/report"
)

func TestInstanceContainerProvenance(t *testing.T) {
	scanner := nativeScanner(t)
	for _, tc := range []struct {
		expr, change string
		uncertain    bool
	}{
		{"this.byKey", "", false},
		{"(this.byKey)", "", false},
		{"((this.byKey as any)!)", "", false},
		{"this.byKey", "this.byKey=other;", true},
		{"this.byKey", "this.byKey[key]=source;", true},
		{"this.byKey", "save(this.byKey);", true},
		{"this.byKey", "this.history.push=replace;", true},
	} {
		src := `import {McpServer} from "@modelcontextprotocol/server";import fs from "node:fs/promises";
 class Batch{private byKey=Object.create(null);private history=[];
 store(key,path){` + tc.change + `if(!this.byKey[key])this.byKey[key]=[];
 this.history.push(path);` + tc.expr + `[key].push(path); delete ` + tc.expr + `[key]; return fs.readFile(path)}}
 const batch=new Batch(); const server=new McpServer({});server.registerTool("write",{},({key,path})=>batch.store(key,path))`
		r := scanNativeFiles(t, scanner, map[string]string{"app.ts": src}).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
		if len(r.FileAccess) != 1 || len(r.FileAccess[0].Sources) != 1 {
			t.Fatal(tc, r.FileAccess)
		}
		for _, op := range []string{"push", "delete"} {
			if !slices.ContainsFunc(r.Effects, func(e report.StateEffect) bool {
				return e.Operation == op && e.Index != nil && src[e.Index.ByteStart:e.Index.ByteEnd] == "key" && e.Allocation != nil
			}) {
				t.Error(tc, op, r.Effects)
			}
		}
		if slices.ContainsFunc(r.Causes, func(c report.TraceCause) bool {
			return c.Reason == "call_effect" && strings.Contains(src[c.Location.ByteStart:c.Location.ByteEnd], "push(path)")
		}) != tc.uncertain {
			t.Error(tc, r.Causes)
		}
	}
}

func TestImplicitInstanceReceiverEscape(t *testing.T) {
	scanner := nativeScanner(t)
	for _, tc := range []struct {
		declaration, inside, outside string
		uncertain                    bool
	}{
		{"hook(){}", "this.hook();", "", false},
		{"hook(){}", "", "batch.hook();", false},
		{"hook=external;", "this.hook();", "", true},
		{"", "this.install=external; this.install();", "", true},
		{"hook(){}", "this.hook=external; this.hook();", "", true},
		{"hook(){} hook=external;", "", "batch.hook();", true},
		{"hook(){} constructor(public hook){}", "", "batch.hook();", true},
		{"get hook(){return external}", "this.hook();", "", true},
		{"get hook(){return external}", "", "batch.hook();", true},
		{"hook(){}", "this.hook();this.hook=external;", "", true},
		{"hook=external;", "(this.hook as any)();", "", true},
	} {
		src := `import {McpServer} from "@modelcontextprotocol/server";
 class Batch{history=[];` + tc.declaration + `store(path){` + tc.inside + `this.history.push(path)}}
 const batch=new Batch(); const server=new McpServer({});server.registerTool("write",{},({path})=>{` + tc.outside + `batch.store(path)})`
		r := scanNativeFiles(t, scanner, map[string]string{"app.ts": src}).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
		if !slices.ContainsFunc(r.Effects, func(e report.StateEffect) bool { return e.Operation == "push" && e.Allocation != nil }) {
			t.Error(tc, r.Effects)
		}
		if slices.ContainsFunc(r.Causes, func(c report.TraceCause) bool {
			return c.Reason == "call_effect" && strings.Contains(src[c.Location.ByteStart:c.Location.ByteEnd], "push(path)")
		}) != tc.uncertain {
			t.Error(tc, r.Causes)
		}
	}
}

func TestImplicitInstanceReceiverForward(t *testing.T) {
	scanner := nativeScanner(t)
	const src = `import {McpServer} from "@modelcontextprotocol/server";
 import {init} from "./use.js";
 class Batch{history=[];hook(){} store(path){this.history.push(path)}}
 const batch=new Batch(); init(batch);
 const server=new McpServer({});server.registerTool("write",{},({path})=>batch.store(path))`
	for _, extra := range []string{"", "publish(arguments[0]);", "eval(code);"} {
		files := map[string]string{"app.ts": src, "use.ts": "export function init(b){" + extra + "b.hook()}"}
		r := scanNativeFiles(t, scanner, files).Targets[0].Analysis.Coverage.Assessment.Registrations[0]
		if slices.ContainsFunc(r.Causes, func(c report.TraceCause) bool {
			return c.Reason == "call_effect" && strings.Contains(src[c.Location.ByteStart:c.Location.ByteEnd], "push(path)")
		}) != (extra != "") {
			t.Error(extra, r.Causes)
		}
	}
}
