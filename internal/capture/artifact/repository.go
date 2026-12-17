package artifact

import (
	"path"
	"strings"

	"github.com/skarm/scout/report"
)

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
		return "codex"
	case "CLAUDE.md", "CLAUDE.local.md":
		return "claude-code"
	case "GEMINI.md":
		return "gemini-cli"
	case "SKILL.md":
		return "agent-skills"
	case ".mcp.json", ".lsp.json":
		return "agent-server"
	case "opencode.json", "opencode.jsonc":
		return "opencode"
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
	case strings.HasSuffix(dir, "/.codex/config.toml") || strings.HasSuffix(dir, "/.codex/hooks.json"):
		return "codex"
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
	case strings.HasSuffix(dir, "/.gemini/settings.json"):
		return "gemini-cli"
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
	return host == "vscode" || host == "devcontainer" || strings.HasSuffix(name, "/.gemini/settings.json") || name == ".gemini/settings.json"
}
