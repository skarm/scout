package agentconfig_test

import (
	"testing"

	"github.com/skarm/scout/internal/agentconfig"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/report"
)

func TestHookExecRequiresAString(t *testing.T) {
	for raw, valid := range map[string]bool{`123`: false, `"123"`: true, `""`: false, `null`: false, `[]`: false} {
		handler, err := jsonconfig.Parse(t.Context(), `{"type":"command","exec":`+raw+`}`)
		if err != nil {
			t.Fatal(err)
		}
		runs := agentconfig.HookRuns(report.HostCopilotCLI, handler)
		if !valid && len(runs) != 0 || valid && (len(runs) != 1 || runs[0].Field != "exec" || runs[0].Value != handler.Get("exec")) {
			t.Errorf("exec %s yielded %v", raw, runs)
		}
	}
}

func TestOpenCodeCommandProjectionPreservesInput(t *testing.T) {
	root, err := jsonconfig.Parse(t.Context(), `{"mcp":{"servers":{"type":"local","command":["tool","one","two"],"environment":{"MODE":"test"},"args":["ignored"]}}}`)
	if err != nil {
		t.Fatal(err)
	}
	servers, key := agentconfig.OpenCodeMCPMap(root)
	server := servers.Get("servers")
	if key != "/mcp" || !agentconfig.OpenCodeServerValid(server) {
		t.Fatal("server named servers was treated as a wrapper")
	}
	projected := agentconfig.OpenCodeForMCPChecks(server)
	if projected.Get("command") != server.Get("command").Elements[0] || projected.Get("env") != server.Get("environment") ||
		len(projected.Get("args").Elements) != 2 || projected.Get("args").Elements[0].String != "one" {
		t.Fatal("command or environment lost its original source")
	}
	if len(server.Get("command").Elements) != 3 || server.Get("args").Elements[0].String != "ignored" || server.Get("env") != nil {
		t.Fatal("projection modified the captured configuration")
	}
}

func TestDeepSeekDisabledGroupAndPointer(t *testing.T) {
	root, err := jsonconfig.Parse(t.Context(), `[{"name":"cordis:group","disabled":true,"config":[{"id":"mcp-manager","config":{"servers":{"demo":{"enabled":true},"a/b~":{}}}}]}]`)
	if err != nil {
		t.Fatal(err)
	}
	var rows []agentconfig.DeepSeekDeclaration
	for row := range agentconfig.DeepSeekRows(root) {
		rows = append(rows, row)
	}
	if len(rows) != 2 || rows[0].Kind != agentconfig.DeepSeekMCP || rows[0].State != agentconfig.StateDisabled ||
		rows[1].Kind != agentconfig.DeepSeekInvalid || rows[1].Key != "/0/config/0/config/servers/a~1b~0" {
		t.Fatalf("unexpected server declarations: %+v", rows)
	}
}
