package artifact

import (
	"path"
	"strings"

	"github.com/skarm/scout/report"
)

const geminiSettingsPath = GeminiDirectory + "/" + GeminiSettings

// RepositoryHost identifies physical entry points without consulting the filesystem.
func RepositoryHost(name string) string {
	if host := projectHost(name); host != "" {
		return host
	}

	base := path.Base(name)
	switch base {
	case ".cursorrules":
		return report.HostCursor
	case "AGENTS.md", "AGENTS.override.md":
		return report.HostCodex
	case "CLAUDE.md", "CLAUDE.local.md":
		return report.HostClaudeCode
	case "GEMINI.md":
		return report.HostGeminiCLI
	case SkillManifest:
		return report.HostAgentSkills
	case MCPConfig, ".lsp.json":
		return "agent-server"
	case "opencode.json", "opencode.jsonc":
		return report.HostOpenCode
	case ".devcontainer.json":
		return "devcontainer"
	case "action.yml", "action.yaml":
		if strings.HasSuffix("/"+path.Dir(name), "/.github/workflows") {
			return "github-workflow"
		}

		return "github-action"
	}

	return configLocation(name, base)
}

func configLocation(name, base string) string {
	dir := "/" + name
	switch {
	case RepositoryOpenCodeEntry(name) != "":
		return report.HostOpenCode
	case strings.HasSuffix(base, ".code-workspace"):
		return "vscode"
	case strings.HasSuffix(dir, "/"+CodexDirectory+"/"+CodexConfig) || strings.HasSuffix(dir, "/"+CodexDirectory+"/hooks.json"):
		return report.HostCodex
	case strings.HasSuffix(dir, "/.github/mcp.json"), strings.HasSuffix(dir, "/.github/copilot/settings.json"), strings.HasSuffix(dir, "/.github/copilot/settings.local.json"):
		return report.HostCopilotCLI
	case strings.HasSuffix(dir, "/.github/copilot-instructions.md") || strings.Contains(dir, "/.github/instructions/") && strings.HasSuffix(name, ".instructions.md") || strings.Contains(dir, "/.github/hooks/") && path.Ext(name) == ".json":
		return report.HostCopilotCLI
	case strings.Contains(dir, "/.github/workflows/") && (path.Ext(name) == ".yml" || path.Ext(name) == ".yaml"):
		return "github-workflow"
	case strings.Contains(dir, "/.devcontainer/") && base == "devcontainer.json":
		return "devcontainer"
	case strings.Contains(dir, "/.vscode/") && (base == "tasks.json" || base == "launch.json" || base == "settings.json" || base == "mcp.json"):
		return "vscode"
	case strings.HasSuffix(dir, "/"+geminiSettingsPath):
		return report.HostGeminiCLI
	case strings.Contains(dir, "/.github/agents/") && strings.HasSuffix(name, ".md") || strings.Contains(dir, "/.github/prompts/") && strings.HasSuffix(name, ".prompt.md"):
		return report.HostCopilotCLI
	}

	return repositoryAgent(dir, name)
}

func repositoryAgent(dir, name string) string {
	for _, client := range []string{"claude", "cursor", "opencode", "gemini", "codex", "qwen", "grok", "kimi-code", "kimi", "zcode", "openclaw", "dsh"} {
		_, part, ok := strings.Cut(dir, "/."+client+"/")
		if !ok {
			continue
		}

		switch part {
		case "settings.json", "settings.local.json", "hooks.json", "mcp.json":
		default:
			if !(strings.HasPrefix(part, "commands/") || strings.HasPrefix(part, "agents/") || strings.HasPrefix(part, "rules/")) || (path.Ext(name) != ".md" && path.Ext(name) != ".mdc") {
				continue
			}
		}

		return repositoryClient(client)
	}

	return ""
}

func RepositoryJSONC(name string) bool {
	host := RepositoryHost(name)
	return host == "vscode" || host == "devcontainer" || strings.HasSuffix(name, "/"+geminiSettingsPath) || name == geminiSettingsPath
}

// TypeScriptConfig identifies TypeScript project configuration files.
func TypeScriptConfig(name string) bool {
	name = path.Base(name)
	return name == "tsconfig.json" || strings.HasPrefix(name, "tsconfig.") && strings.HasSuffix(name, ".json")
}
