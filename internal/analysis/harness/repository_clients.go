package harness

import (
	"path"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/agentconfig"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/hookevent"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/report"
)

func repositoryHookEvent(host, name string) bool {
	switch host {
	case report.HostCursor:
		return hookevent.Grok(name)
	case report.HostGeminiCLI, report.HostGrokCLI, report.HostQwenCode:
		return hookevent.ForHost(host, name)
	case report.HostKimiCode:
		return agentconfig.KimiHookEvent(name)
	case report.HostCopilotCLI:
		switch name {
		case "sessionStart", "sessionEnd", "userPromptSubmitted", "preToolUse", "postToolUse", "errorOccurred":
			return true
		}
	}

	return hookevent.Known(name)
}

func repoPatterns(n *jsonconfig.Node) bool {
	const (
		maxPatterns     = 256
		maxPatternBytes = 4096
	)

	items := repoList(n)
	if len(items) == 0 || len(items) > maxPatterns {
		return false
	}

	for _, v := range items {
		if v.Kind != jsonconfig.KindString || strings.TrimSpace(v.String) == "" || len(v.String) > maxPatternBytes {
			return false
		}
	}

	return true
}

func (f *repoFile) additionalConfig(root *jsonconfig.Node) {
	if artifact.RepositoryManifest(f.name) != "" {
		f.entry(root, componentManifest, "plugin", "installation_unknown", true)

		for _, key := range []string{fieldCommands, fieldAgents, fieldSkills, fieldHooks, fieldMCPServers, fieldLSPServers, "systemPromptPath", "contextFileName"} {
			n := root.Get(key)
			if n == nil || n.Kind == jsonconfig.KindObject {
				continue
			}

			f.componentPaths(n, key)
		}
	} else if root.Get(fieldHooks) != nil && root.Get(fieldHooks).Kind == jsonconfig.KindString {
		f.invalid("unsupported_hook_path")
	}

	if f.host == report.HostGeminiCLI {
		if n := root.Get("context").Get("fileName"); n != nil {
			f.componentPaths(n, "context_filename")
		}
	}

	if f.host == report.HostOpenCode {
		if n := root.Get("instructions"); n != nil {
			f.componentPaths(n, "instructions")
		}

		f.openCodeEntries(root)
	}

	if f.host == report.HostCodex {
		if n := root.Get("notify"); n != nil {
			i := f.entry(n, report.ComponentHook, "notify", "event_and_client_trust", true)
			f.argv(i, f.root, repoWords(n))
		}
	}

	if path.Base(f.name) == ".lsp.json" || path.Base(f.name) == "lsp.json" {
		f.languageServers(root)
	}
}

func (f *repoFile) languageServers(root *jsonconfig.Node) {
	for _, server := range root.Members {
		n := server.Value

		i := f.entry(n, componentServer, "lsp", "configured", true)
		if cmd, ok := n.Get(fieldCommand).Text(); ok {
			f.command(i, f.root, cmd, n.Get(fieldArgs))
		} else {
			f.gap(i, "unsupported_server")
		}
	}
}

func (f *repoFile) componentPaths(n *jsonconfig.Node, key string) {
	for _, v := range repoList(n) {
		i := f.entry(v, componentDeclaration, key, "declared", false)

		p, ok := v.Text()
		if !ok || path.Ext(p) == "" {
			f.gap(i, "unsupported_component_path")
			continue
		}

		f.local(i, f.root, p, "component", "manifest_path")
	}
}

// Inheritance is potential. No installed client's current working directory
// or trust state is inferred from a project file.
func (b *RepositoryBuilder) inherited(i int, files map[string]report.File) {
	e := &b.report.Entries[i]
	if b.graph.Components[i].Host != report.HostCodex {
		return
	}

	if b.worktrees[e.Root] {
		return
	}

	for dir := path.Dir(e.Root); e.Root != "."; dir = path.Dir(dir) {
		if !b.step(true) {
			return
		}

		name := path.Join(dir, "AGENTS.md")
		if alt := path.Join(dir, "AGENTS.override.md"); files[alt].Size > 0 {
			name = alt
		}

		if files[name].Size > 0 {
			e.Scopes = append(e.Scopes, name)
		}

		if dir == "." || b.worktrees[dir] {
			break
		}
	}
}

func (b *RepositoryBuilder) worktree(name string) string {
	for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
		if b.worktrees[dir] {
			return dir
		}
	}

	return "."
}

func (f *repoFile) openCodeEntries(root *jsonconfig.Node) {
	if path.Base(f.name) == "package.json" {
		n := root.Get("exports").Get("./server")
		if n == nil {
			n = root.Get("main")
		}

		i := f.entry(n, componentExtension, "plugin", "installation_unknown", true)
		if raw, ok := n.Text(); ok {
			f.local(i, path.Dir(f.name), raw, "implementation", "package_entry")
		} else {
			f.gap(i, "unsupported_plugin_entry")
		}

		return
	}

	for _, key := range []string{"plugin", "plugins"} {
		if list := root.Get(key); list != nil {
			for _, item := range repoList(list) {
				i := f.entry(item, componentExtension, key, "installation_unknown", true)
				if i < 0 {
					return
				}

				raw, ok := agentconfig.OpenCodePluginValue(item).Text()
				switch {
				case !ok || raw == "":
					f.gap(i, "invalid_plugin")
				case strings.HasPrefix(raw, "./"), strings.HasPrefix(raw, "../"):
					f.openCodeLocalPlugin(i, raw)
				default:
					f.report.Entries[i].External = true
				}
			}
		}
	}
}

func (f *repoFile) openCodeLocalPlugin(i int, raw string) {
	base := path.Dir(f.name)

	if !agentconfig.OpenCodeScript(raw) {
		for _, file := range []string{"package.json", "index.ts", "index.js"} {
			candidate := path.Join(raw, file)
			if _, found := slices.BinarySearch(f.names, path.Join(base, candidate)); found {
				raw = candidate
				break
			}
		}
	}

	if path.Base(raw) == "package.json" {
		f.local(i, base, raw, "component", "plugin_package")
	} else {
		f.local(i, base, raw, "implementation", "plugin_entry")
	}
}
