package artifact_test

import (
	"testing"

	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/report"
)

func TestRepositoryEntryLocations(t *testing.T) {
	for path, host := range map[string]string{
		".gemini/rules/a.md":                        report.HostGeminiCLI,
		".qwen/rules/a.md":                          report.HostQwenCode,
		".kimi-code/agents/a.md":                    report.HostKimiCode,
		".dsh/commands/local.md":                    report.HostDeepSeekHarness,
		".kimi-code/SYSTEM.md":                      report.HostKimiCode,
		"hooks/hooks.json":                          report.HostAgentPlugins,
		".openclaw/openclaw.json":                   report.HostOpenClaw,
		".claude/rules/a.txt":                       "",
		"AGENTS.override.md":                        report.HostCodex,
		"CLAUDE.local.md":                           report.HostClaudeCode,
		"GEMINI.md":                                 report.HostGeminiCLI,
		".cursorrules":                              report.HostCursor,
		"SKILL.md":                                  report.HostAgentSkills,
		".lsp.json":                                 "agent-server",
		"opencode.jsonc":                            report.HostOpenCode,
		".opencode/tools/a.ts":                      report.HostOpenCode,
		".opencode/plugins/x/index.js":              report.HostOpenCode,
		".opencode/plugins/a.js":                    report.HostOpenCode,
		".opencode/plugins/x/src/index.js":          "",
		".devcontainer.json":                        "devcontainer",
		".devcontainer/my/devcontainer.json":        "devcontainer",
		"action.yaml":                               "github-action",
		".github/workflows/action.yml":              "github-workflow",
		".github/workflows/build.yaml":              "github-workflow",
		".vscode/tasks.json":                        "vscode",
		"test.code-workspace":                       "vscode",
		".vscode/notes.json":                        "",
		".codex/hooks.json":                         report.HostCodex,
		".github/mcp.json":                          report.HostCopilotCLI,
		".github/instructions/test.instructions.md": report.HostCopilotCLI,
		".github/agents/local.md":                   report.HostCopilotCLI,
		".gemini/settings.json":                     report.HostGeminiCLI,
		".claude/rules/example.md":                  report.HostClaudeCode,
		".cursor/rules/local.mdc":                   report.HostCursor,
		"gemini-extension.json":                     report.HostGeminiCLI,
		"QWEN.md":                                   report.HostQwenCode,
		"GROK.md":                                   report.HostGrokCLI,
	} {
		if got := artifact.RepositoryHost("sub/" + path); got != host {
			t.Errorf("%s: got %q want %q", path, got, host)
		}
	}
}
