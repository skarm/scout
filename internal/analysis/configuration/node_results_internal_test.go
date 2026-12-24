//go:build !coreonly && cgo

package configuration

import (
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
)

func TestNodeResultTypes(t *testing.T) {
	for _, tc := range []struct{ code, want string }{
		{`const result=await Promise.all(values)`, "array"},
		{`const pending=Promise.allSettled(values);const result=await pending`, "array"},
		{`const result=Promise.all(values)`, "promise"},
		{`const result=await Promise.race(values)`, ""},
		{`const Promise=custom;const result=await Promise.all(values)`, ""},
		{`globalThis.Promise=custom;const result=await Promise.all(values)`, ""},
		{`const p=Promise;p.allSettled=custom;const result=await Promise.allSettled(values)`, ""},
		{`Array.prototype.then=custom;const result=await Promise.all(values)`, ""},
		{`const result=await (flag ? Promise.all(values) : Promise.any(values))`, ""},

		{`import fs from "node:fs/promises"; const encoding="utf8"; const result=await fs.readFile(path,{encoding})`, "string"},
		{`import fs from "node:fs/promises"; const opts={encoding:"utf8"}; opts.encoding=null; const result=await fs.readFile(path,opts)`, ""},
		{`globalThis.Buffer=custom;const result=Buffer.from(data)`, ""},
		{`import {StringDecoder} from "string_decoder";const dec=new StringDecoder();dec.end=custom; const result=dec.end(input)`, ""},

		{`const result=Buffer.from("x")`, "buffer"},
		{`import {Buffer as Bytes} from "node:buffer";const result=Bytes.concat([]).toString("utf8")`, "string"},
		{`import * as bytes from "buffer";const result=bytes.Buffer.alloc(8)`, "buffer"},
		{`const Buffer={from(x){return x}};const result=Buffer.from("x")`, ""},
		{`Buffer.from=custom;const result=Buffer.from("x")`, ""},
		{`import {Buffer} from "./buffer";const result=Buffer.alloc(1)`, ""},
		{`import {StringDecoder as Decoder} from "node:string_decoder";const result=new Decoder("utf8")`, "decoder"},
		{`import {StringDecoder} from "string_decoder";const dec=new StringDecoder();const result=dec.write(input)`, "string"},
		{`import {StringDecoder} from "other";const result=new StringDecoder()`, ""},
		{`import fs from "node:fs";const result=fs.readFileSync(path,"utf8")`, "string"},
		{`import fs from "node:fs";const result=fs.readFile(path,"utf8",cb)`, ""},
		{`import fs from "node:fs";const result=await fs.promises.readFile(path,{encoding:"utf8"})`, "string"},
		{`import {promises as fs} from "fs";const result=await fs.readFile(path)`, "buffer"},
		{`import fs from "fs/promises";const result=fs.readFile(path,"utf-8")`, "promise"},
		{`import {readFile as read} from "node:fs/promises";const p=read(path,"utf-8");const result=await p`, "string"},
		{`import fs from "node:fs/promises";const result=await fs.readFile(path,{encoding:null})`, "buffer"},
		{`import fs from "node:fs/promises";const result=await fs.readFile(path,{encoding:"utf8",...opts})`, ""},
		{`import fs from "node:fs/promises";const result=await fs.readFile(path,flag?"utf8":null)`, ""},
		{`import fs from "node:fs/promises";fs.readFile=custom;const result=await fs.readFile(path)`, ""},
		{`import fs from "other";const result=await fs.readFile(path,"utf8")`, ""},
		{`const result=await result`, ""},
	} {
		t.Run(tc.code, func(t *testing.T) {
			d := document.Prepare(t.Context(), artifact.NewFile("test.ts", []byte(tc.code), false))
			for _, u := range d.Units() {
				tree, ok := u.Tree.(scriptsyntax.Tree)
				if !ok || tree.Root == nil {
					continue
				}
				s := &script{root: tree.Root, inParams: map[*jsNode]bool{}, ctx: t.Context(), d: d, u: u, r: &Registrations{}, scopes: map[*jsNode]*scope{}, imports: map[*jsNode]string{}, left: 10000}
				s.index(tree.Root, nil)
				value := s.scopes[tree.Root].values["result"]
				if value == nil {
					t.Fatal("missing result")
				}
				if got := s.builtinType(value); got != tc.want || s.left <= 0 {
					t.Fatalf("got %q, want %q (remaining %d)", got, tc.want, s.left)
				}
				return
			}
			t.Fatal("no syntax tree")
		})
	}
}

func TestFulfilledRaceRequiresEveryAlternative(t *testing.T) {
	for _, tc := range []struct{ executor, participants, want string }{
		{"(yes,no)=>no(reason)", "value,other", "string"},
		{"(yes,no)=>yes(unknown)", "value,other", ""},
		{"(yes,no)=>save({yes})", "value,other", ""},
		{"(yes,no)=>no(reason)", "value,,other", ""},
		{"(yes,no)=>no(reason)", "value,...unknown", ""},
		{"(yes,no)=>no(reason)", "value,other,external", ""},
	} {
		src := `import fs from "node:fs/promises";async function wrap(value){const other=new Promise(` + tc.executor + `);try{return await Promise.race([` + tc.participants + `])}finally{cleanup()}}const result=await wrap(fs.realpath(name))`
		s, _ := mutationScript(t, src)
		s.graph = &fsGraph{}
		if got := s.builtinType(s.scopes[s.root].values["result"]); got != tc.want {
			t.Error(tc, got)
		}
	}
}
