package mcp_test

import (
	"encoding/base64"
	"testing"

	"github.com/skarm/scout/mcp"
)

func TestMCPKeepsTheOriginalReportForMarkedSkill(t *testing.T) {
	s := newServer(t, mcp.DefaultOptions())
	markdown := "<!-- scout:check-workflow -->\n\n```sh\nprintf '%s\\n' '{}' > report.json\n" +
		"jq -e 'has(\"items\")' report.json\n```\n"
	result := mcpCall(t, s, "scan_skill", map[string]any{
		"name": "SKILL.md", "data_base64": base64.StdEncoding.EncodeToString([]byte(markdown)),
	})
	doc := mcpDocument(t, result)

	if len(doc.Run.Targets) != 1 || doc.Run.Targets[0].Analysis.SkillWorkflows != nil {
		t.Fatal("MCP included advisory workflow data")
	}
}
