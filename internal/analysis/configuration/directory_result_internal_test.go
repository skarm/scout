//go:build !coreonly && cgo

package configuration

import "testing"

func TestDirectoryResult(t *testing.T) {
	for _, tc := range []struct{ code, want string }{
		{`const out=await p.readdir(path)`, "strings"},
		{`const out=p.readdir(path)`, "promise"},
		{`const out=fs.readdirSync(path,"utf8")`, "strings"},
		{`const out=fs.readdirSync(path,"buffer")`, "array"},
		{`const out=await fs.promises.readdir(path,{withFileTypes:true})`, "dirents"},
		{`const out=await p.readdir(path,{withFileTypes:true,encoding:"buffer"})`, "array"},
		{`const out=await p.readdir(path,{withFileTypes:false,encoding:null})`, "strings"},
		{`const withFileTypes=true;const out=await list(path,{withFileTypes})`, "dirents"},
		{`const opts={withFileTypes:true}; opts.withFileTypes=false;const out=await p.readdir(path,opts)`, "array"},
		{`const out=await p.readdir(path,flag?{withFileTypes:true}:"utf8")`, "array"},
		{`const out=await p.readdir(path,flag?"ascii":{encoding:"utf8"})`, "strings"},
		{`const out=await p.readdir(path,{withFileTypes:enabled})`, "array"},
		{`const out=await p.readdir(path,{withFileTypes:true,...rest})`, "array"},
		{`const out=await p.readdir(path,{withFileTypes:true,withFileTypes:false})`, "array"},
		{`const out=await p.readdir(path,{[key]:true})`, "array"},
		{`const out=await fake.readdir(path)`, ""},
		{`p.readdir=custom;const out=await p.readdir(path)`, ""},
		{`const out=fs.readdir(path,cb)`, ""},
	} {
		t.Run(tc.code, func(t *testing.T) {
			s, _ := mutationScript(t, `import fs from "node:fs";import p,{readdir as list} from "fs/promises";`+tc.code)
			out := s.scopes[s.root].values["out"]
			if out == nil {
				t.Fatal("missing result")
			}
			if got := s.builtinType(out); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
