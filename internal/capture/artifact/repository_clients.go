package artifact

import (
	"path"
	"strings"

	"github.com/skarm/scout/report"
)

func repositoryClient(dir string) string {
	switch dir {
	case "claude":
		return report.HostClaudeCode
	case "gemini":
		return report.HostGeminiCLI
	case "qwen":
		return report.HostQwenCode
	case "grok":
		return report.HostGrokCLI
	case "kimi", "kimi-code":
		return report.HostKimiCode
	case "dsh":
		return report.HostDeepSeekHarness
	default:
		return dir
	}
}

func RepositoryManifest(name string) string {
	for _, item := range []struct{ name, host string }{
		{ClaudePluginManifest, report.HostClaudeCode},
		{CodexPluginManifest, report.HostCodex},
		{CursorPluginManifest, report.HostCursor},
		{CopilotPluginManifest, report.HostCopilotCLI},
		{CopilotGitHubManifest, report.HostCopilotCLI},
		{KimiPluginManifest, report.HostKimiCode},
		{KimiPluginDotManifest, report.HostKimiCode},
		{GrokPluginManifest, report.HostGrokCLI},
		{ZCodePluginManifest, report.HostZCode},
		{OpenClawManifest, report.HostOpenClaw},
		{"gemini-extension.json", report.HostGeminiCLI},
		{"qwen-extension.json", report.HostQwenCode},
	} {
		if strings.HasSuffix("/"+name, "/"+item.name) {
			return item.host
		}
	}

	return ""
}

func projectHost(name string) string {
	if host := RepositoryManifest(name); host != "" {
		return host
	}

	dir, base := path.Base(path.Dir(name)), path.Base(name)
	switch {
	case dir == GrokDirectory && (base == GrokConfig || base == GrokLSP) || base == "GROK.md":
		return report.HostGrokCLI
	case dir == OpenClawDirectory && (base == OpenClawConfig || base == OpenClawHookManifest):
		return report.HostOpenClaw
	case DeepSeekSettingsName(name, "") || DeepSeekCordisName(name) && strings.Contains("/"+name, "/.dsh/"):
		return report.HostDeepSeekHarness
	case (dir == KimiDirectory || dir == KimiLegacyDirectory) && (base == KimiConfig || base == KimiMCP || base == "SYSTEM.md"):
		return report.HostKimiCode
	case dir == QwenDirectory && (base == QwenSettings || base == QwenLSP) || base == "QWEN.md":
		return report.HostQwenCode
	case dir == ZCodeDirectory && base == ZCodeConfig || base == ZCodeRootConfig || strings.HasSuffix("/"+name, "/"+ZCodeSharedMCP):
		return report.HostZCode
	case strings.HasSuffix("/"+name, "/"+DefaultHooksPath):
		return report.HostAgentPlugins
	}

	return ""
}

// RepositoryOpenCodeEntry identifies workspace scripts and plugin package candidates.
func RepositoryOpenCodeEntry(name string) string {
	dir, file := path.Split(name)
	parent := strings.TrimSuffix(dir, "/")
	script := path.Ext(file) == ".js" || path.Ext(file) == ".ts"

	switch {
	case script && strings.HasSuffix("/"+parent, "/.opencode/tools"):
		return "tool"
	case script && strings.HasSuffix("/"+parent, "/.opencode/plugins"):
		return "extension"
	case strings.HasSuffix("/"+path.Dir(parent), "/.opencode/plugins"):
		switch file {
		case "package.json", "index.js", "index.ts":
			return "extension"
		}
	}

	return ""
}
