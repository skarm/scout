//go:build !coreonly && cgo

package configuration

import (
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
)

func mutationScript(t *testing.T, code string) (*script, *jsNode) {
	t.Helper()
	d := document.Prepare(t.Context(), artifact.NewFile("input.ts", []byte(code), false))
	for _, u := range d.Units() {
		tree, ok := u.Tree.(scriptsyntax.Tree)
		if !ok || tree.Root == nil {
			continue
		}
		s := &script{ctx: t.Context(), d: d, u: u, r: &Registrations{}, root: tree.Root, left: 100000, scopes: map[*jsNode]*scope{}, imports: map[*jsNode]string{}, inParams: map[*jsNode]bool{}}
		s.index(s.root, nil)
		if len(s.calls) == 0 {
			t.Fatal("missing call")
		}
		return s, s.calls[len(s.calls)-1].Child("function").Child("object")
	}
	t.Fatal("missing syntax tree")
	return nil, nil
}

func TestProcessMutationIdentities(t *testing.T) {
	for _, tc := range []struct {
		input                string
		cwd, chdir, replaced bool
	}{
		{"Object.assign(new Error('msg'), {code});", false, false, false},
		{"Object.assign(new TypeError(), external);", false, false, false},
		{"const err = {}; const alias=err; alias.cwd=other; alias[key]=fn;", false, false, false},
		{"const a=process; const b=a; b.cwd=other;", true, false, false},
		{"const p=globalThis.process; Object.assign(p,{cwd});", true, false, false},
		{"const p=global.process; Object.assign(p,{['chdir']:fn});", false, true, false},
		{"Object.assign(process,{code});", false, false, false},
		{"Object['assign'](process,source);", true, true, false},
		{"const apply=Object.assign; apply(process,{cwd});", true, false, false},
		{"let change=other; if(flag){change=Object.assign} change(process,{cwd});", true, false, false},
		{"const p=flag? process : {}; p['chdir']=other;", false, true, false},
		{"unknown[size - offset]=other;", false, false, false},
		{"unknown[prefix + suffix]=other;", true, true, true},
		{"process[unknown]=other;", true, true, false},
		{"const g=globalThis; g.process=newProcess;", false, false, true},
		{"Object.assign(global,{process:fake});", false, false, true},
		{"const proto=Object.prototype; proto.chdir=other;", false, true, false},
		{"Object.assign(Array.prototype,{cwd});", false, false, false},
		{"Object.defineProperty(process,'cwd',descriptor);", true, false, false},
		{"globalThis.Array=process; Array.chdir=other;", false, true, false},
		{"globalThis.JSON=globalThis; JSON.Array=process; Array.cwd=other;", true, false, false},
		{"globalThis[key]=custom; Object.assign(new Error(),{cwd});", true, false, true},
		{"delete process.cwd;", true, false, false},
		{"delete globalThis.process;", false, false, true},
		{"Object.assign=other; const alias=Object.assign({},{}); alias.cwd=custom;", true, false, false},
		{"const alias=Object.assign({},{}); alias.cwd=custom;", false, false, false},
		{"const Error=custom; Object.assign(new Error(),{cwd});", true, false, false},
		{"globalThis.Error=custom; Object.assign(new Error(),{cwd});", true, false, false},
		{"function f(process){process.cwd=fn}", true, false, false},
		{"{const process={};process.cwd=fn}", false, false, false},
	} {
		t.Run(tc.input, func(t *testing.T) {
			s, receiver := mutationScript(t, tc.input+"\nprocess.cwd()")
			if replaced := s.builtinGlobal(receiver) == ""; replaced != tc.replaced {
				t.Fatalf("global replaced = %t", replaced)
			}
			for name, want := range map[string]bool{"cwd": tc.cwd, "chdir": tc.chdir} {
				if got := s.overridden(receiver, name); got != want {
					t.Fatalf("%s changed=%v, want %v", name, got, want)
				}
			}
		})
	}
}

func TestArrayMutationIdentities(t *testing.T) {
	for _, tc := range []struct {
		write   string
		changed bool
	}{
		{"const r=Reflect; r.set(xs,'join',custom);", true},
		{"const r=Reflect; r.set(ys,'join',custom);", false},
		{"const alias=xs;alias.join=fn;", true},
		{"const alias=ys;alias.join=fn;", false},
		{"Object.assign(xs,{join});", true},
		{"Object.assign(ys,{join});", false},
		{"const proto=Array.prototype;proto.join=fn;", true},
		{"String.prototype.join=fn;", false},
		{"const p=xs;p[unknown]=fn;", true},
		{"Object.assign(ys,dynamic);", false},
	} {
		t.Run(tc.write, func(t *testing.T) {
			s, receiver := mutationScript(t, "const xs=[],ys=[];"+tc.write+"xs.join()")
			if got := s.builtinType(receiver); got != "array" {
				t.Fatalf("got type %q", got)
			}
			if got := s.overridden(receiver, "join"); got != tc.changed {
				t.Fatalf("changed=%t", got)
			}
		})
	}
}

func TestFileReadAliasesAndMutations(t *testing.T) {
	for _, tc := range []struct {
		write string
		ok    bool
	}{
		{"const other={};other[key]=replace;", true},
		{"file.promises.readFile=replace;", false},
		{"file.promises=external;", false},
		{"const alias=storage;alias.readFile=replace;", false},
	} {
		s, _ := mutationScript(t, `import file,{promises as storage} from "node:fs";`+tc.write+`async function load(path){return await storage.readFile(path,"utf8")}`)
		if got := s.fileReadType(s.calls[len(s.calls)-1], true); (got == "string") != tc.ok {
			t.Fatal(tc.write, got)
		}
	}
}
