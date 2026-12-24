//go:build !coreonly && cgo

package configuration

import (
	"testing"

	"github.com/skarm/scout/report"
)

func TestDestructuredCallback(t *testing.T) {
	for _, tc := range []struct {
		body          string
		read, unknown bool
	}{
		{"pass(read)", true, false},
		{"immediate({cb:read})", true, false},
		{"renamed({cb:read})", true, false},
		{"defaulted()", true, false},
		{"defaulted(undefined)", true, false},
		{"defaulted({cb:()=>null})", false, false},
		{"run({cb:read})", true, false},
		{"run({cb:read,...other})", true, true},
		{"run({...other,cb:read})", true, false},
		{"run(other)", false, true},
		{"run({cb:other})", false, true},
		{"const o={cb:read};o.cb=other;run(o)", true, true},
		{"run({cb:()=>0});run({cb:read})", true, false},
		{"run({cb:read});run({cb:other})", true, true},
	} {
		t.Run(tc.body, func(t *testing.T) {
			s, _ := mutationScript(t, `
 import fs from "node:fs"
 function read(){fs.readFileSync("input")}
 function pass(cb){run({cb})}
 function immediate({cb}){cb()}
 function renamed({cb:fn}){fn()}
 function defaulted(options={cb:read}){const {cb}=options;cb()}
 function run(options={}){const {cb}=options;function inner(){cb?.()}inner()}
 function entry(){`+tc.body+`}`)
			tool := &report.Registration{}
			x := fsTrace{tool: tool, graph: &fsGraph{}, left: 100000, visited: map[visit]bool{}}
			x.solve(handlerLink{s: s, fn: s.scopes[s.root].values["entry"]})
			var unknown bool
			for _, c := range tool.Causes {
				unknown = unknown || c.Reason == "callback_target"
			}
			if (len(tool.FileAccess) > 0) != tc.read || unknown != tc.unknown {
				t.Fatalf("reads=%d unknown=%v causes=%+v", len(tool.FileAccess), unknown, tool.Causes)
			}
		})
	}
}

func TestRecursiveObjectCallbackKey(t *testing.T) {
	s, _ := mutationScript(t, "function walk(options){if(flag)walk({cb:()=>null})}function entry(){walk({})}")
	tool := &report.Registration{}
	x := fsTrace{tool: tool, graph: &fsGraph{}, left: 100000, visited: map[visit]bool{}}
	x.solve(handlerLink{s: s, fn: s.scopes[s.root].values["entry"]})
	if len(x.recursive) == 0 || len(tool.Causes) != 0 {
		t.Fatalf("missed recursion: %+v", tool.Causes)
	}
}
