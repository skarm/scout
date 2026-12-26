//go:build !coreonly && cgo

package configuration

import (
	"reflect"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/report"
)

func TestMutationBudgetPreservesRegistration(t *testing.T) {
	const code = `import {McpServer} from "@modelcontextprotocol/sdk/server/mcp.js";
globalThis.JSON=globalThis; JSON.Array=process; Array.cwd=other;
const server=new McpServer({});
server.registerTool("demo",{},(input)=>process.chdir(input.path))`
	doc := document.Prepare(t.Context(), artifact.NewFile("input.ts", []byte(code), false))
	read := func(quota uint64) report.Assessment {
		var a report.Assessment
		r := SourceTools(t.Context(), []document.File{doc}, nil, quota, report.ExtractionReport{})
		r.Report(&a)
		return a
	}
	// This fixture reaches the chdir projection at 231 operations. Before
	// propagation was deterministic, 230 could either record or miss it.
	for _, quota := range []uint64{230, 231, 100000} {
		base := read(quota)
		if len(base.Registrations) != 1 || base.Registrations[0].NameSHA256 != identifierHash("demo") {
			t.Fatalf("quota %d lost registration: %+v", quota, base)
		}
		access := base.Registrations[0].FileAccess
		if quota == 230 {
			if len(access) != 0 || len(base.Gaps) == 0 || base.Gaps[0].Reason != "filesystem_limit" {
				t.Fatalf("low quota lost the limit: %+v", base)
			}
		} else if len(access) != 1 || access[0].Operation != "chdir" || access[0].ParameterSHA256 != identifierHash("path") {
			t.Fatalf("quota %d lost chdir evidence: %+v", quota, base)
		}
		for range 64 {
			got := read(quota)
			if !reflect.DeepEqual(got, base) {
				t.Fatalf("quota %d changed the assessment: gaps %v vs %v", quota, got.Gaps, base.Gaps)
			}
		}
	}
}

func TestFileAccessThroughAssignmentAndAlias(t *testing.T) {
	for _, body := range []string{
		"let file; fs.readFileSync(file=input.path)",
		"const read=fs.readFileSync; read(input.path)",
	} {
		s, _ := mutationScript(t, `import fs from "node:fs";function entry(input){`+body+`}`)
		tool := &report.Registration{}
		x := fsTrace{tool: tool, graph: &fsGraph{}, left: 100000, visited: map[visit]bool{}}
		x.solve(handlerLink{s: s, fn: s.scopes[s.root].values["entry"]})
		if len(tool.FileAccess) != 1 || tool.FileAccess[0].Operation != "readFile" || tool.FileAccess[0].ParameterSHA256 != identifierHash("path") {
			t.Errorf("%s unexpected file access %+v, causes %+v", body, tool.FileAccess, tool.Causes)
		}
	}
}

func TestDynamicSchemaContainerKeepsRegistration(t *testing.T) {
	for _, key := range []string{"properties", "oneOf"} {
		code := `import {McpServer} from "@modelcontextprotocol/sdk/server/mcp.js";
const server=new McpServer({});
server.registerTool("demo",{inputSchema:{type:"object",` + key + `:external}},()=>null)`
		doc := document.Prepare(t.Context(), artifact.NewFile("input.ts", []byte(code), false))
		r := SourceTools(t.Context(), []document.File{doc}, nil, 100000, report.ExtractionReport{})
		if len(r.tools) != 1 || len(r.gaps) == 0 {
			t.Errorf("%s lost registration or uncertainty: %+v %+v", key, r.tools, r.gaps)
		}
	}
}

func TestFileAccessThroughInputKey(t *testing.T) {
	for _, tc := range []struct{ key, name string }{
		{"'path'", "path"},
		{"`path`", "path"},
		{"`path${suffix}`", ""},
		{"key", ""},
	} {
		s, _ := mutationScript(t, `import fs from "node:fs";function entry(input){fs.readFileSync(input[`+tc.key+`])}`)
		tool := &report.Registration{}
		x := fsTrace{tool: tool, graph: &fsGraph{}, left: 100000, visited: map[visit]bool{}}
		x.solve(handlerLink{s: s, fn: s.scopes[s.root].values["entry"]})
		if len(tool.FileAccess) != 1 || tool.FileAccess[0].ParameterSHA256 != identifierHash(tc.name) {
			t.Errorf("%s unexpected file access %+v", tc.key, tool.FileAccess)
		}
	}
}
