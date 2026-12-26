package agentplugins_test

import (
	"testing"

	"github.com/skarm/scout/internal/agentplugins"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
)

func parse(t *testing.T, data string) *jsonconfig.Node {
	t.Helper()
	root, err := jsonconfig.Parse(t.Context(), data)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func TestPortableServerFields(t *testing.T) {
	for _, tc := range []struct {
		fields   string
		v10, v11 bool
	}{
		{`"env":{"APP_DATA":"${PLUGIN_DATA}"}`, true, true},
		{`"env":{"PLUGIN_ROOT":"other"}`, false, false},
		{`"env":{"APP":"ok","PLUGIN_DATA":"other"}`, false, false},
		{`"extensions":{"org.example":{"mode":"local"}}`, false, true},
		{`"extensions":{"org.example":null}`, false, false},
		{`"extensions":{"org.example":{},"org.other":1}`, false, false},
	} {
		server := parse(t, `{"type":"stdio","command":"tool",`+tc.fields+`}`)
		if got := agentplugins.V1_0.ValidMCPServer(server); got != tc.v10 {
			t.Errorf("1.0 %s got %t", tc.fields, got)
		}
		if got := agentplugins.V1_1.ValidMCPServer(server); got != tc.v11 {
			t.Errorf("1.1 %s got %t", tc.fields, got)
		}
	}
}

func TestHookExtensionNamespaces(t *testing.T) {
	for value, want := range map[string]bool{`{}`: true, `{"enabled":true}`: true, `[]`: false, `true`: false} {
		hook := parse(t, `{"command":"tool","extensions":{"org.example":`+value+`}}`)
		if got := agentplugins.ValidHook(hook); got != want {
			t.Errorf("extension %s got %t", value, got)
		}
	}
}
