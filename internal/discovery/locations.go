package discovery

import (
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/capture/rootfs"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/report"
)

const (
	fieldEnabledPlugins = "enabledPlugins"
	fieldProjects       = "projects"
)

const (
	codeAncestorLimit     = "ancestor_limit"
	codeProjectUnreadable = "project_unreadable"
)

const (
	maxDiscoveryAncestorDepth = 64
)

const (
	codexHomeDirectory  = artifact.CodexDirectory
	claudeHomeDirectory = ".claude"
	claudeGlobalConfig  = artifact.ClaudeGlobalConfig
	mcpServersField     = "mcpServers"
	mcpServersPointer   = "/" + mcpServersField
)

const kindMCPServer = "mcp-server"

const codeInvalidRoot = "invalid_root"

func (b *builder) user() {
	for _, agent := range b.agents {
		b.userRoots(agent)
	}
}

func (b *builder) userRoots(agent agentLayout) {
	override := *agent.homeOverride(&b.options)

	b.openUser(b.options.Home, agent.id, true, override == "", func(t *tree) {
		t.readLocations(agent.user)

		if override == "" {
			t.readLocations(agent.defaultHome)
		}
	})

	if override != "" {
		b.openUser(override, agent.id, false, true, func(t *tree) { t.readLocations(agent.relocated) })
	}

	if agent.id == report.HostZCode && !b.zcodeNativeMCP {
		b.open(b.options.Home, agent.id, scopeUser, false, func(user *tree) {
			user.mcpFile(artifact.ZCodeSharedMCP)
		})
	}
}

func (t *tree) readLocations(locations []location) {
	for _, item := range locations {
		// A nil reader protects an alternate path handled by another location.
		if item.read != nil {
			item.read(t, item.path)
		}
	}
}

func (t *tree) codex(base string) {
	t.codexConfig(path.Join(base, artifact.CodexConfig))
	t.skills(path.Join(base, "skills"))
	t.plugins(path.Join(base, "plugins/cache"))
}

func (t *tree) claude(base string) {
	t.settings(path.Join(base, artifact.ClaudeSettings))
	t.skills(path.Join(base, "skills"))
	t.commands(path.Join(base, "commands"))

	for _, dir := range []string{"cache", "repos", "synced"} {
		t.plugins(path.Join(base, "plugins", dir))
	}
}

func (t *tree) claudeGlobal(name string) {
	defer t.b.trackCoverage(coverageKey{t.agent, scopeUser, kindMCPServer}, coverageKey{t.agent, scopeProject, kindMCPServer})()

	// The ordinary and explicit agent homes can refer to the same root.
	if _, found := t.b.sources[t.absolute(name)]; found {
		return
	}

	n := t.config(name, false)
	if n == nil {
		return
	}

	t.servers(n.Get(mcpServersField), name, mcpServersPointer)
	t.claudeProjectRegistrations(name, n.Get(fieldProjects))
}

func (t *tree) claudeProjectRegistrations(name string, projects *jsonconfig.Node) {
	if projects == nil || len(t.b.options.Projects) == 0 {
		return
	}

	defer t.b.trackCoverage(coverageKey{t.agent, scopeProject, kindMCPServer})()

	if projects.Kind != jsonconfig.KindObject {
		t.b.issue(codeInvalidMCPConfig, t.absolute(name))
		return
	}

	for _, project := range projects.Members {
		if !filepath.IsAbs(project.Key) || !t.b.selectedProject(project.Key) {
			continue
		}

		if project.Value.Kind != jsonconfig.KindObject {
			t.b.issue(codeInvalidMCPConfig, t.absolute(name))
			continue
		}

		local := *t
		local.scope, local.project = scopeProject, project.Key
		key := "/projects/" + pointer(project.Key)
		local.servers(project.Value.Get(mcpServersField), name, key+mcpServersPointer)

		for _, field := range []string{"disabledMcpServers", "enabledMcpServers"} {
			local.enablementList(project.Value.Get(field), name, key+"/"+field, kindMCPServer, field == "enabledMcpServers")
		}
	}
}

func (b *builder) selectedProject(name string) bool {
	return b.projectNames[rootfs.CleanTarget(name)]
}

// Resolve only caller-selected paths, before reading registrations. Configuration
// keys remain data: they never cause filesystem access outside these roots.
func (b *builder) prepareProjects() {
	defer b.trackProjectCoverage()()

	b.projectNames = make(map[string]bool)
	planned := make(map[string]bool)

	for _, selected := range b.options.Projects {
		absolute, err := rootfs.AbsoluteTarget(selected)
		if err != nil {
			b.issue(codeInvalidRoot, selected)
			continue
		}

		b.protectProjectAncestors(absolute)

		resolved, err := b.options.resolveRoot(absolute)
		if err != nil {
			b.issue(codeProjectUnreadable, absolute)

			if prefix, resolveErr := resolvePath(absolute); resolveErr == nil {
				b.protectProjectAncestors(prefix)
			}

			continue
		}

		// Publication guards cover every selected alias even if discovery's
		// work budget or deadline was exhausted before reaching this project.
		b.protectProjectAncestors(resolved)

		if !b.step(selected) {
			continue
		}

		b.prepareAncestors(absolute, resolved, planned)
	}
}

func (b *builder) projects() {
	defer b.trackProjectCoverage()()

	for _, dir := range b.projectDirs {
		if b.stopped || b.ctx.Err() != nil {
			return
		}

		for _, agent := range b.agents {
			b.projectLocations(b.sourcePaths.canonical(dir), agent)
		}
	}
}

// Use exactly the same ancestors for registrations and filesystem discovery.
func (b *builder) prepareAncestors(selected, dir string, planned map[string]bool) {
	boundary := b.options.projectBoundaries[dir]
	for depth := 0; depth < maxDiscoveryAncestorDepth && !b.stopped && b.ctx.Err() == nil; depth++ {
		if !planned[dir] {
			b.projectDirs = append(b.projectDirs, dir)
			planned[dir] = true
		}

		b.projectNames[dir] = true
		b.projectNames[selected] = true

		if dir == boundary {
			return
		}

		parent := projectParent(dir, b.options.Home)
		if parent == "" {
			return
		}

		selected = projectParentSpelling(selected, dir, parent)
		dir = parent
	}

	if !b.stopped && b.ctx.Err() == nil {
		b.issue(codeAncestorLimit, dir)
	}
}

// A symlink's containing directory can be unrelated to its target's parent.
// Resolve only ancestors of the path supplied by the caller.
func projectParentSpelling(selected, dir, parent string) string {
	if selected == dir || filepath.Clean(selected) != selected {
		return parent
	}

	alias := filepath.Dir(selected)
	if resolved, err := rootfs.Resolve(alias); err == nil && resolved == parent {
		return alias
	}

	return parent
}

func (b *builder) projectLocations(dir string, agent agentLayout) {
	defer b.trackCoverage(coverageKey{agent.id, scopeProject, ""}, coverageKey{agent.id, scopePlugin, ""})()

	b.open(dir, agent.id, scopeProject, true, func(t *tree) {
		t.project = t.base
		t.readLocations(agent.project)
	})
}

func projectParent(dir, home string) string {
	_, gitErr := os.Lstat(filepath.Join(dir, ".git"))
	if parent := filepath.Dir(dir); gitErr != nil && parent != dir && !samePath(dir, home) {
		return parent
	}

	return ""
}

func samePath(a, b string) bool {
	absolute, err := rootfs.Resolve(b)
	if err != nil || a == absolute {
		return err == nil
	}

	left, err := os.Stat(a)
	if err != nil {
		return false
	}

	right, err := os.Stat(absolute)

	return err == nil && os.SameFile(left, right)
}

func (t *tree) codexProject(base string) {
	t.codexConfig(path.Join(base, artifact.CodexConfig))
}

func (t *tree) claudeProject(base string) {
	t.settings(path.Join(base, artifact.ClaudeSettings))
	t.settings(path.Join(base, artifact.ClaudeLocalSettings))
	t.skills(path.Join(base, "skills"))
	t.commands(path.Join(base, "commands"))
}

func (b *builder) system() {
	for _, agent := range b.agents {
		if root := agent.systemRoot(); root != "" {
			b.systemLocations(root, agent)
		}
	}
}

func (b *builder) systemLocations(root string, agent agentLayout) {
	keys := []coverageKey{{agent.id, scopeSystem, ""}}
	if agent.id == report.HostCodex {
		keys = append(keys, coverageKey{agent.id, scopePlugin, ""})
	}

	defer b.trackCoverage(keys...)()

	b.open(root, agent.id, scopeSystem, false, func(t *tree) { t.readLocations(agent.system) })
}

func (t *tree) commands(root string) {
	defer t.trackKinds(kindCommand)()

	before := len(t.b.out.Components)
	t.walk(root, 0, func(dir string) bool {
		for _, entry := range t.entries(dir) {
			if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".md") {
				continue
			}

			file := path.Join(dir, entry.Name())
			if t.read(file, true) != nil {
				t.component(kindCommand, strings.TrimSuffix(entry.Name(), ".md"), file, file, "", stateUnknown)
			}
		}

		return false
	})

	if len(t.b.out.Components) > before {
		t.b.target(t.absolute(root))
	}
}

func (t *tree) settings(source string) {
	defer t.trackKinds(kindHook, kindPlugin, kindMCPServer)()

	if n := t.config(source, false); n != nil {
		t.claudeHooks(n.Get("hooks"), source)
		t.enablement(n.Get(fieldEnabledPlugins), source, "/"+fieldEnabledPlugins, kindPlugin)

		for _, key := range []string{"enabledMcpjsonServers", "disabledMcpjsonServers"} {
			t.enablementList(n.Get(key), source, "/"+key, kindMCPServer, key == "enabledMcpjsonServers")
		}
	}
}

func (t *tree) enablementList(n *jsonconfig.Node, source, key, kind string, enabled bool) {
	if n == nil {
		return
	}

	defer t.trackKinds(kind)()

	if n.Kind != jsonconfig.KindArray {
		t.b.issue(codeInvalidEnablement, t.absolute(source))
		return
	}

	for i, entry := range n.Elements {
		if !t.b.step(t.absolute(source)) {
			return
		}

		if value, ok := entry.Text(); ok {
			t.setting(kind, value, declaredState(enabled), source, key+"/"+strconv.Itoa(i))
		} else {
			t.b.issue(codeInvalidEnablement, t.absolute(source))
		}
	}
}

func (t *tree) enablement(n *jsonconfig.Node, source, key, kind string) {
	if n == nil {
		return
	}

	defer t.trackKinds(kind)()

	if n.Kind != jsonconfig.KindObject {
		t.b.issue(codeInvalidEnablement, t.absolute(source))
		return
	}

	for _, entry := range n.Members {
		if entry.Value.Kind != jsonconfig.KindBool {
			t.b.issue(codeInvalidEnablement, t.absolute(source))
			continue
		}

		t.setting(kind, entry.Key, declaredState(entry.Value.Bool), source, key+"/"+pointer(entry.Key))
	}
}

func (t *tree) setting(kind, selector, state, source, key string) {
	t.b.out.Enablement = append(t.b.out.Enablement, Enablement{
		Agent: t.agent, Kind: kind, Selector: selector,
		State: state, Source: t.absolute(source), Key: key, Scope: t.scope, Project: t.project,
	})
}
