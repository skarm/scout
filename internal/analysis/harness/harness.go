// Package harness interprets captured packages without filesystem, process,
// environment or network access. Adapters describe declarations, not execution.
package harness

import (
	"context"
	"encoding/json"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/skarm/scout/internal/agentconfig"
	"github.com/skarm/scout/internal/agentplugins"
	"github.com/skarm/scout/internal/analysis/analysisbudget"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/hookpolicy"
	"github.com/skarm/scout/internal/analysis/hooktrace"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

const (
	componentCommand           = "command"
	componentAgent             = "agent"
	componentWorkflow          = "workflow"
	activationConditional      = "conditional"
	issuePluginJSONInvalid     = "plugin_json_invalid"
	issuePluginTOMLInvalid     = "plugin_toml_invalid"
	issuePluginTOMLUnavailable = "plugin_toml_unavailable"
	issueHarnessLimit          = "harness_issue_limit"
)

const (
	issueComponentFrontmatterUnverified          = "component_frontmatter_unverified"
	issueComponentLimit                          = "component_limit"
	issueEdgeLimit                               = "edge_limit"
	issueHandlerDependencyClosureUnverified      = "handler_dependency_closure_unverified"
	issueHookSourceCommandLimit                  = "hook_source_command_limit"
	issueHookSourceDiagnosticLimit               = "hook_source_diagnostic_limit"
	issueInvalidHarnessRequest                   = "invalid_harness_request"
	issueMarketplaceInstallClosureUnverified     = "marketplace_install_closure_unverified"
	issueNestedComponentDiscoveryUnverified      = "nested_component_discovery_unverified"
	issuePluginAppMappingUnverified              = "plugin_app_mapping_unverified"
	issuePluginComponentPathTypeInvalid          = "plugin_component_path_type_invalid"
	issuePluginConfigMergeUnverified             = "plugin_config_merge_unverified"
	issuePluginConfigShapeInvalid                = "plugin_config_shape_invalid"
	issuePluginDefaultConfigActivationUnverified = "plugin_default_config_activation_unverified"
	issuePluginDependencyShapeUnverified         = "plugin_dependency_shape_unverified"
	issuePluginExtensionUnverified               = "plugin_extension_unverified"
	issuePluginHookArgsInvalid                   = "plugin_hook_args_invalid"
	issuePluginHookCommandInvalid                = "plugin_hook_command_invalid"
	issuePluginHookDisableUnverified             = "plugin_hook_disable_unverified"
	issuePluginHookEventUnverified               = "plugin_hook_event_unverified"
	issuePluginHookManifestUnverified            = "plugin_hook_manifest_unverified"
	issuePluginHookPromptInvalid                 = "plugin_hook_prompt_invalid"
	issuePluginHookTypeUnverified                = "plugin_hook_type_unverified"
	issuePluginHooksInvalid                      = "plugin_hooks_invalid"
	issuePluginHostConfigurationUnverified       = "plugin_host_configuration_unverified"
	issuePluginInputUnavailable                  = "plugin_input_unavailable"
	issuePluginJSONUnavailable                   = "plugin_json_unavailable"
	issuePluginLayoutUnverified                  = "plugin_layout_unverified"
	issuePluginLimit                             = "plugin_limit"
	issuePluginLoaderSemanticsLimited            = "plugin_loader_semantics_limited"
	issuePluginMCPWrapperUnverified              = "plugin_mcp_wrapper_unverified" //nolint:gosec // G101: diagnostic identifier.
	issuePluginMCPWrappersAmbiguous              = "plugin_mcp_wrappers_ambiguous" //nolint:gosec // G101: diagnostic identifier.
	issuePluginManifestMissing                   = "plugin_manifest_missing"
	issuePluginMetadataTypeInvalid               = "plugin_metadata_type_invalid"
	issuePluginNameInvalid                       = "plugin_name_invalid"
	issuePluginObjectExpected                    = "plugin_object_expected"
	issuePluginReferenceLimit                    = "plugin_reference_limit"
	issuePluginReferenceUnresolved               = "plugin_reference_unresolved"
	issuePluginServerCommandInvalid              = "plugin_server_command_invalid"
	issuePluginServerInvalid                     = "plugin_server_invalid"
	issuePluginServerMapInvalid                  = "plugin_server_map_invalid"
	issuePluginServerTransportAmbiguous          = "plugin_server_transport_ambiguous"
	issuePluginServerTransportUnverified         = "plugin_server_transport_unverified"
	issuePluginServerURLInvalid                  = "plugin_server_url_invalid"
	issuePluginSettingsCommandInvalid            = "plugin_settings_command_invalid"
	issuePluginUnknownField                      = "plugin_unknown_field"
)

const formatInvalid = "invalid"

const (
	componentAppConfig            = "app_config"
	componentDependency           = "dependency"
	componentHandler              = "handler"
	componentHostConfig           = "host_config"
	componentInstruction          = "instruction"
	componentMarketplace          = "marketplace"
	componentSettingsCommand      = "settings_command"
	componentUnsupportedExtension = "unsupported_extension"
)

const (
	activationUnknown = "unknown"
	hostUnknown       = "unknown"
)

const version = "2"

const (
	activationInactiveForProfile = "inactive_for_profile"
	selectionHostDefault         = "host_default"
)

type entry struct {
	hooktrace.File
	name string
}
type namespace struct {
	id      string
	entries map[string]*entry
	byPath  map[string]*entry
	names   []string
}
type builder struct {
	ctx            context.Context
	r              report.ComponentGraph
	spaces         []*namespace
	nodes          map[string]int
	edges          map[string]bool
	issues         map[string]bool
	references     map[string]bool
	containerRoots map[string]bool
	work           analysisbudget.Sequence
	hookTracer     *hooktrace.Tracer
	hooks          hookpolicy.Policy
}
type candidate struct {
	ns                   *namespace
	root, host, manifest string
	projectSettings      bool
	nativeWorkspace      bool
	portable             agentplugins.Version
}
type plugin struct {
	manifest                   *entry
	b                          *builder
	ns                         *namespace
	root, host, id, activation string
	index                      int
	processedConfigs           map[string]bool
	rootNode                   string
	projectSettings            bool
	nativeWorkspace            bool
	portable                   agentplugins.Version
}

type candidateSet struct {
	b      *builder
	seen   map[string]bool
	values []candidate
}

const (
	maxPlugins         = 128
	maxComponents      = 4096
	maxEdges           = 8192
	maxReferences      = 4096
	maxGraphOperations = 500000
)

func Limits() report.HarnessLimits {
	return report.HarnessLimits{Plugins: maxPlugins, Components: maxComponents, Edges: maxEdges, References: maxReferences, Operations: maxGraphOperations}
}

// Discover reuses whole-file trees from bounded preparation and prepares
// captured files selected by native manifests. Only actual archive members form
// virtual directory namespaces; decoded strings and metadata cannot impersonate files.
func Discover(ctx context.Context, inventory []report.File, docs []document.File, extraction report.ExtractionReport, opts report.HarnessOptions) report.ComponentGraph {
	return discover(ctx, inventory, document.ForkPreparation(docs), extraction, opts, nil)
}

// DiscoverWithHookShell prepares captured hook files as their manifest paths
// resolve. Discovery then reads the same JSON tree used by shell preparation.
func DiscoverWithHookShell(ctx context.Context, inventory []report.File, docs []document.File, extraction report.ExtractionReport, opts report.HarnessOptions) (report.ComponentGraph, []document.File) {
	graph, out, _ := DiscoverWithHookSources(ctx, inventory, docs, extraction, opts)
	return graph, out
}

// DiscoverWithHookSources also retains the local source paths of command hooks.
func DiscoverWithHookSources(ctx context.Context, inventory []report.File, docs []document.File, extraction report.ExtractionReport, opts report.HarnessOptions) (report.ComponentGraph, []document.File, hooktrace.Sources) {
	out := document.ForkPreparation(docs)

	var sources hooktrace.Sources

	graph := discover(ctx, inventory, out, extraction, opts, &sources)

	return graph, out, sources
}

func discover(ctx context.Context, inventory []report.File, docs []document.File, extraction report.ExtractionReport, opts report.HarnessOptions, sources *hooktrace.Sources) report.ComponentGraph {
	host := opts.Host
	if host == "" {
		host = report.HostAuto
	}

	b := builder{
		ctx:            ctx,
		nodes:          map[string]int{},
		edges:          map[string]bool{},
		references:     map[string]bool{},
		containerRoots: map[string]bool{},
		issues:         map[string]bool{},
		r: report.ComponentGraph{
			RequestedHost: host,
			FormatScope:   "documented-subset-not-runtime-loader-validation",
			Limits:        Limits(),
			Plugins:       []report.PluginInterpretation{},
			Components:    []report.Component{},
			Edges:         []report.ComponentEdge{},
			References:    []report.ComponentReference{},
			Issues:        []report.HarnessIssue{},
		},
	}
	if opts.Validate() != nil {
		b.issue(issueInvalidHarnessRequest, "", "", formatInvalid)
		return b.r
	}

	b.work = analysisbudget.Sequence{Context: ctx, Limit: b.r.Limits.Operations, Observer: &b}
	if !b.work.Spend(0) {
		return b.r
	}

	if sources != nil {
		b.hookTracer = hooktrace.New(&b.work, opts.ShellHookRoot, b.r.Limits.References, func() {
			b.issue(issueHookSourceDiagnosticLimit, "", "", report.OutcomePartial)
		})
	}

	b.spaces = namespaces(inventory, docs, extraction)

	b.hooks = hookpolicy.Bind(ctx, docs, extraction)
	for _, space := range b.spaces {
		if parent, archived := artifact.ArchiveParentPath(space.id); archived {
			b.containerRoots[parent] = true
		}
	}

	candidates := b.candidates(host)
	for _, c := range candidates {
		if !b.step() {
			break
		}

		p := b.plugin(c)
		p.discover()
	}

	b.standaloneSkills()
	b.finish()

	if sources != nil {
		*sources = b.hookTracer.Sources()
	}

	return b.r
}

func (b *builder) candidates(host string) []candidate {
	set := candidateSet{b: b, seen: map[string]bool{}}

	for _, ns := range b.spaces {
		found := false

		for _, name := range ns.names {
			if !b.step() {
				break
			}

			found = found || path.Base(name) == agentplugins.ManifestFile
			set.addFile(ns, name, host)
		}
		// Manifestless Claude plugins require explicit caller intent. Auto cannot
		// distinguish a plugin directory from an arbitrary repository with hooks.
		if !found && slices.Contains([]string{report.HostClaudeCode, report.HostCodex}, host) &&
			!set.seen[candidate{ns: ns, root: ".", host: host, nativeWorkspace: true}.key()] && !b.containerCollection(ns) {
			set.add(candidate{ns: ns, root: ".", host: host})
		}

		if !found && host == report.HostGrokCLI && grokStandalonePackage(ns) {
			set.add(candidate{ns: ns, root: ".", host: host})
		}

		if host == report.HostAuto {
			set.addProjectHookSettings(ns)
		}
	}

	sort.Slice(set.values, func(i, j int) bool { return candidateLess(set.values[i], set.values[j]) })

	return set.values
}

func (s *candidateSet) addFile(ns *namespace, name, host string) {
	switch path.Base(name) {
	case agentplugins.ManifestFile, artifact.KimiPluginManifest:
		if c, ok := pluginCandidate(ns, name, host); ok {
			s.add(c)
		}
	case agentconfig.QwenManifest:
		s.add(candidate{ns: ns, root: path.Dir(name), host: report.HostQwenCode, manifest: name})
	case agentconfig.GeminiManifest:
		s.add(candidate{ns: ns, root: path.Dir(name), host: report.HostGeminiCLI, manifest: name})
	case artifact.OpenClawManifest:
		s.add(candidate{ns: ns, root: path.Dir(name), host: report.HostOpenClaw, manifest: name})
	case "package.json":
		if openClawPackageCandidate(ns, name) {
			s.add(candidate{ns: ns, root: path.Dir(name), host: report.HostOpenClaw, manifest: name})
		}
	}

	s.b.marketplace(ns, name)

	if c, ok := nativeWorkspaceCandidate(ns, name, host); ok {
		s.add(c)
	}

	if c, ok := deepSeekCandidate(ns, name, host); ok {
		s.add(c)
	}

	if c, ok := zcodeWorkspaceCandidate(ns, name, host); ok {
		s.add(c)
	}

	if c, ok := kimiWorkspaceCandidate(ns, name, host); ok {
		s.add(c)
	}

	if c, ok := qwenWorkspaceCandidate(ns, name, host); ok {
		s.add(c)
	}

	if root, ok := grokLocalPackageRoot(name); ok && grokManifest(ns, root) == "" {
		s.add(candidate{ns: ns, root: root, host: report.HostGrokCLI})
	}
}

func (s *candidateSet) addProjectHookSettings(ns *namespace) {
	for _, name := range ns.names {
		if !s.b.step() {
			return
		}

		dir := path.Dir(name)
		base := path.Base(name)

		if path.Base(dir) != ".claude" || base != artifact.ClaudeSettings && base != artifact.ClaudeLocalSettings {
			continue
		}

		e := ns.entries[name]
		if e.Doc == nil || !slices.ContainsFunc(e.Doc.Units(), projectSettingsHasHooks) {
			continue
		}

		s.add(candidate{ns: ns, root: path.Dir(dir), host: report.HostClaudeCode, projectSettings: true})
	}
}

func projectSettingsHasHooks(unit document.Unit) bool {
	tree, ok := unit.Tree.(parse.JSONTree)

	return ok && unit.Origin == "file" && tree.Root.Get(fieldHooks) != nil
}

func (b *builder) marketplace(ns *namespace, name string) {
	host := hostUnknown
	if zcodeMarketplace(ns, name, b.r.RequestedHost) {
		host = report.HostZCode
	} else if !grokMarketplace(ns, name) && !(path.Base(name) == "marketplace.json" &&
		(strings.Contains("/"+name, "/.claude-plugin/") || strings.Contains("/"+name, "/.agents/plugins/"))) {
		return
	}

	e := ns.entries[name]
	b.node("", componentMarketplace, e, host, activationUnknown, whole(e), "catalog")
	b.issue(issueMarketplaceInstallClosureUnverified, "", e.Meta.Path, report.OutcomePartial)
}

func (b *builder) standaloneSkills() {
	// Inventory skills independently of plugins. These are instruction candidates,
	// not assertions of schema validity or automatic model invocation.
	for _, ns := range b.spaces {
		for _, name := range ns.names {
			if !b.step() {
				break
			}

			if path.Base(name) == artifact.SkillManifest {
				e := ns.entries[name]
				b.node("", report.ComponentSkill, e, report.HostAgentSkills, activationUnknown, whole(e), "standalone")
			}
		}
	}
}

func (b *builder) step() bool { return b.work.Spend(1) }

func (b *builder) BudgetStopped(reason analysisbudget.StopReason) {
	code := "harness_operation_limit"
	if reason == analysisbudget.Cancelled {
		code = "harness_cancelled"
	}

	b.issue(code, "", "", report.OutcomePartial)
}

func (b *builder) issue(code, pid, file, status string) {
	if b.issues["issue_limit"] {
		return
	}

	key := identity(code, pid, file, status)
	if b.issues[key] {
		return
	}

	b.issues[key] = true
	if len(b.r.Issues) >= b.r.Limits.References {
		if !b.issues["issue_limit"] {
			b.issues["issue_limit"] = true
			b.r.Issues = append(b.r.Issues, report.HarnessIssue{Code: issueHarnessLimit, Status: report.OutcomePartial})
		}

		return
	}

	b.r.Issues = append(b.r.Issues, report.HarnessIssue{Code: code, PluginID: pid, Path: file, Status: status})
}

func (b *builder) node(pid, kind string, e *entry, host, activation string, s *report.SourceRef, salt string) string {
	file := ""
	name := ""

	if e != nil {
		file = e.Meta.Path
		name = e.name
	}

	sourceID := ""

	if s != nil {
		raw, _ := json.Marshal(s)
		sourceID = string(raw)
	}

	id := identity("component-v1", pid, kind, file, host, activation, sourceID, salt)
	if _, ok := b.nodes[id]; ok {
		return id
	}

	if len(b.r.Components) >= b.r.Limits.Components {
		b.issue(issueComponentLimit, pid, file, report.OutcomePartial)
		return ""
	}

	b.nodes[id] = len(b.r.Components)
	b.r.Components = append(b.r.Components, report.Component{
		ID:          id,
		PluginID:    pid,
		Kind:        kind,
		Path:        file,
		PackagePath: name,
		Host:        host,
		Activation:  activation,
		Source:      s,
	})

	return id
}

func (b *builder) edge(from, to, relation, basis, activation string, s *report.SourceRef) {
	if from == "" || to == "" {
		return
	}

	raw, _ := json.Marshal(s)

	id := identity("edge-v1", from, to, relation, basis, activation, string(raw))
	if b.edges[id] {
		return
	}

	if len(b.r.Edges) >= b.r.Limits.Edges {
		b.issue(issueEdgeLimit, "", "", report.OutcomePartial)
		return
	}

	b.edges[id] = true
	b.r.Edges = append(b.r.Edges, report.ComponentEdge{
		ID:         id,
		From:       from,
		To:         to,
		Relation:   relation,
		Basis:      basis,
		Activation: activation,
		Source:     s,
	})
}

func (b *builder) plugin(c candidate) *plugin {
	id := identity("plugin-v1", c.ns.id, c.root, c.host)
	if c.nativeWorkspace {
		id = identity("project-v1", c.ns.id, c.root, c.host)
	}

	activation := activationUnknown

	if b.r.RequestedHost != report.HostAuto && c.host != hostUnknown && c.host != report.HostAgentPlugins {
		if b.r.RequestedHost == c.host {
			activation = activationConditional
		} else {
			activation = activationInactiveForProfile
		}
	}

	manifests := make([]string, 0)

	var e *entry
	if c.manifest != "" {
		e = c.ns.entries[c.manifest]
		manifests = append(manifests, e.Meta.Path)
	}

	p := &plugin{
		manifest:         e,
		b:                b,
		ns:               c.ns,
		root:             c.root,
		host:             c.host,
		id:               id,
		activation:       activation,
		index:            len(b.r.Plugins),
		processedConfigs: map[string]bool{},
		projectSettings:  c.projectSettings,
		nativeWorkspace:  c.nativeWorkspace,
		portable:         c.portable,
	}

	adapter, kind := c.host+"-layout-subset", "plugin"
	contract := "docs-2026-10-26-subset"

	if c.projectSettings || c.nativeWorkspace {
		adapter, kind = c.host+"-project-settings-subset", "host_project"
	}

	if c.portable != "" {
		adapter, contract = "agent-plugins-subset", "agent-plugins-"+string(c.portable)
	}

	b.r.Plugins = append(b.r.Plugins, report.PluginInterpretation{
		ID:             id,
		Host:           c.host,
		Namespace:      c.ns.id,
		Root:           c.root,
		Manifests:      manifests,
		AdapterID:      adapter,
		AdapterVersion: version,
		Contract:       contract,
		FormatStatus:   report.OutcomePartial,
		Activation:     activation,
		Assumptions:    []string{"No host binary/version, trust grants or installation are evaluated; only closed captured Claude hook-disable precedence is modeled.", "Paths are resolved only against this package namespace; external configuration is not read."},
	})
	p.rootNode = b.node(id, kind, e, c.host, activation, whole(e), c.ns.id+"/"+c.root)

	return p
}

func (b *builder) finish() {
	sort.Slice(b.r.Components, func(i, j int) bool { return b.r.Components[i].ID < b.r.Components[j].ID })
	sort.Slice(b.r.Edges, func(i, j int) bool { return b.r.Edges[i].ID < b.r.Edges[j].ID })
	sort.Slice(b.r.References, func(i, j int) bool { return b.r.References[i].ID < b.r.References[j].ID })
	sort.Slice(b.r.Issues, func(i, j int) bool {
		a, c := b.r.Issues[i], b.r.Issues[j]
		if a.PluginID != c.PluginID {
			return a.PluginID < c.PluginID
		}

		if a.Path != c.Path {
			return a.Path < c.Path
		}

		return a.Code < c.Code
	})
}

// A scan of a bundle is not an instruction to install an invented outer plugin.
// Manifestless default-layout candidates remain supported inside each namespace.
func (b *builder) containerCollection(ns *namespace) bool {
	for _, name := range []string{artifact.SkillManifest, artifact.DefaultHooksPath, artifact.MCPConfig, ".lsp.json"} {
		if ns.entries[name] != nil {
			return false
		}
	}

	for _, name := range []string{"skills", "commands", "agents"} {
		if len(ns.descendants(name)) > 0 {
			return false
		}
	}

	for _, name := range ns.names {
		if !b.step() {
			return true
		}

		if b.containerRoots[ns.entries[name].Meta.Path] {
			return true
		}
	}

	return false
}

func (c candidate) key() string {
	key := c.ns.id + "\x00" + c.root + "\x00" + c.host
	if c.nativeWorkspace {
		key += "\x00workspace"
	}

	return key
}

func (s *candidateSet) add(c candidate) {
	key := c.key()
	if s.seen[key] {
		return
	}

	s.seen[key] = true
	if len(s.values) >= s.b.r.Limits.Plugins {
		s.b.issue(issuePluginLimit, "", "", report.OutcomePartial)
		return
	}

	s.values = append(s.values, c)
}

func pluginCandidate(ns *namespace, name, requestedHost string) (candidate, bool) {
	root, host := manifestLayout(name)

	c := candidate{ns: ns, root: root, host: host, manifest: name}
	if host == report.HostKimiCode {
		return c, name == kimiManifest(ns, root)
	}

	if host == hostUnknown && qwenPluginProfile(ns, root, requestedHost) {
		c.portable = agentplugins.ManifestVersion(capturedJSON(ns.entries[name]))
		if c.portable != "" {
			c.host = report.HostQwenCode

			return c, ns.entries[path.Join(root, agentconfig.QwenManifest)] == nil
		}
	}

	if zcodePluginProfile(ns, root, host, requestedHost) {
		c.host = report.HostZCode
		return c, name == zcodeManifest(ns, root)
	}

	if host == report.HostGrokCLI && grokMarketplace(ns, name) {
		return c, false
	}

	if grokPluginProfile(ns, root, host, requestedHost) {
		c.host = report.HostGrokCLI
		c.portable = agentplugins.ManifestVersion(capturedJSON(ns.entries[path.Join(root, agentplugins.ManifestFile)]))

		return c, name == grokManifest(ns, root)
	}

	if host == report.HostCodex {
		// The Codex compatibility manifest belongs to the same portable package.
		return c, agentplugins.ManifestVersion(capturedJSON(ns.entries[path.Join(root, agentplugins.ManifestFile)])) == ""
	}

	if host == report.HostCopilotCLI || requestedHost == report.HostCopilotCLI || copilotMarker(ns, root) {
		if host == hostUnknown || host == report.HostCopilotCLI || host == report.HostClaudeCode {
			c.host = report.HostCopilotCLI
			c.portable = agentplugins.ManifestVersion(capturedJSON(ns.entries[name]))

			return c, name == copilotManifest(ns, root)
		}
	}

	if host == report.HostCursor && agentplugins.ManifestVersion(capturedJSON(ns.entries[path.Join(root, agentplugins.ManifestFile)])) != "" {
		return c, false
	}

	if host != hostUnknown {
		return c, true
	}

	manifest := capturedJSON(ns.entries[name])

	c.portable = agentplugins.ManifestVersion(manifest)
	if c.portable != "" {
		c.host = report.HostAgentPlugins
		if requestedHost == report.HostCursor || ns.entries[path.Join(root, artifact.CursorPluginManifest)] != nil {
			c.host = report.HostCursor
		} else if requestedHost == report.HostCodex || agentplugins.OpenAISettings(manifest) != nil ||
			ns.entries[path.Join(root, artifact.CodexPluginManifest)] != nil {
			c.host = report.HostCodex
		}
	}

	return c, true
}

func copilotMarker(ns *namespace, root string) bool {
	return ns.entries[path.Join(root, artifact.CopilotPluginManifest)] != nil || ns.entries[path.Join(root, artifact.CopilotGitHubManifest)] != nil
}

func copilotManifest(ns *namespace, root string) string {
	if name := path.Join(root, agentplugins.ManifestFile); agentplugins.ManifestVersion(capturedJSON(ns.entries[name])) != "" {
		return name
	}

	for _, legacy := range agentconfig.CopilotLegacyManifests() {
		if name := path.Join(root, legacy); ns.entries[name] != nil {
			return name
		}
	}

	return ""
}

func capturedJSON(e *entry) *jsonconfig.Node {
	if e != nil && e.Doc != nil {
		for _, u := range e.Doc.Units() {
			if tree, ok := u.Tree.(parse.JSONTree); u.Origin == "file" && ok {
				return tree.Root
			}
		}
	}

	return nil
}

func manifestLayout(name string) (string, string) {
	if root, host := artifact.NativePluginManifest(name); host != "" {
		return root, host
	}

	return path.Dir(name), hostUnknown
}

func candidateLess(a, c candidate) bool {
	if a.ns.id != c.ns.id {
		return a.ns.id < c.ns.id
	}

	if a.root != c.root {
		return a.root < c.root
	}

	if a.host != c.host {
		return a.host < c.host
	}

	return !a.nativeWorkspace && c.nativeWorkspace
}

func (p *plugin) issue(code, file, status string) {
	p.b.issue(code, p.id, file, status)

	if status == formatInvalid {
		p.b.r.Plugins[p.index].FormatStatus = formatInvalid
	}
}
func (p *plugin) entry(name string) *entry { return p.ns.entries[path.Join(p.root, name)] }
func (p *plugin) object(e *entry) *jsonconfig.Node {
	if e == nil {
		return nil
	}

	if e.Doc == nil {
		p.issue(issuePluginInputUnavailable, e.Meta.Path, report.OutcomePartial)
		return nil
	}

	for _, u := range e.Doc.Units() {
		if u.Origin == "file" && (u.Language == language.JSON || (p.host == report.HostGrokCLI || p.host == report.HostKimiCode || p.host == report.HostCodex) && u.Language == language.TOML) {
			return p.jsonObject(e, u)
		}
	}

	p.issue(issuePluginJSONUnavailable, e.Meta.Path, report.OutcomePartial)

	return nil
}

func (p *plugin) jsonObject(e *entry, u document.Unit) *jsonconfig.Node {
	root := p.configRoot(e, u)
	if root != nil && root.Kind != jsonconfig.KindObject {
		p.issue(issuePluginObjectExpected, e.Meta.Path, formatInvalid)
		return nil
	}

	return root
}

func (p *plugin) configRoot(e *entry, u document.Unit) *jsonconfig.Node {
	if t, ok := u.Tree.(parse.JSONTree); ok && t.Root != nil {
		return t.Root
	}

	status := report.OutcomePartial
	code := issuePluginJSONUnavailable
	invalid := issuePluginJSONInvalid

	if u.Language == language.TOML {
		code, invalid = issuePluginTOMLUnavailable, issuePluginTOMLInvalid
	}

	if u.Language == language.YAML {
		code, invalid = "plugin_yaml_unavailable", "plugin_yaml_invalid"
	}

	if u.Status == report.OutcomeFailed || u.Status == report.UnitParseError {
		status = formatInvalid
		code = invalid
	}

	p.issue(code, e.Meta.Path, status)

	return nil
}

func namespaces(inventory []report.File, docs []document.File, extraction report.ExtractionReport) []*namespace {
	byPath := make(map[string]*document.File, len(docs))
	for i := range docs {
		byPath[docs[i].Artifact().Metadata().Path] = &docs[i]
	}

	spaces := map[string]*namespace{}

	for _, m := range inventory {
		putNamespace(spaces, byPath, artifact.RootNamespace, m.Path, m)
	}

	for _, o := range extraction.Objects {
		if archiveNamespaceMember(o.Role, o.ExtractorID) {
			putNamespace(spaces, byPath, artifact.ArchiveNamespace(o.ParentPath), o.MemberName, o.File)
		}
	}

	for _, o := range extraction.Skipped {
		if archiveNamespaceMember(o.Role, o.ExtractorID) {
			putNamespace(spaces, byPath, artifact.ArchiveNamespace(o.ParentPath), o.MemberName, report.File{
				Path:   o.ParentPath + "#unread-member/" + o.MemberName,
				Size:   o.DeclaredSize,
				Status: report.CaptureSkipped,
				Reason: o.Reason,
			})
		}
	}

	ids := make([]string, 0, len(spaces))
	for id := range spaces {
		ids = append(ids, id)
	}

	sort.Strings(ids)

	out := make([]*namespace, 0, len(ids))
	for _, id := range ids {
		n := spaces[id]
		sort.Strings(n.names)
		out = append(out, n)
	}

	return out
}

func putNamespace(spaces map[string]*namespace, byPath map[string]*document.File, id, name string, m report.File) {
	n := spaces[id]
	if n == nil {
		n = &namespace{id: id, entries: map[string]*entry{}}
		// Traces use captured paths, which differ from archive member names.
		n.byPath = n.entries
		if id != artifact.RootNamespace {
			n.byPath = map[string]*entry{}
		}

		spaces[id] = n
	}
	// Input paths have already been validated by capture/extraction. Do not
	// normalize ambiguous duplicate names into a trusted entry.
	if _, ok := n.entries[name]; ok {
		return
	}

	n.entries[name] = &entry{File: hooktrace.File{Meta: m, Doc: byPath[m.Path]}, name: name}
	n.byPath[m.Path] = n.entries[name]
	n.names = append(n.names, name)
}
func identity(v ...string) string { raw, _ := json.Marshal(v); return artifact.Hash(raw) }
func whole(e *entry) *report.SourceRef {
	if e == nil || e.Doc == nil {
		return nil
	}

	return &report.SourceRef{
		Path:       e.Meta.Path,
		SHA256:     e.Meta.SHA256,
		ByteEnd:    len(e.Doc.Artifact().Content()),
		SpanSHA256: e.Meta.SHA256,
	}
}

func ref(e *entry, s source.Span) *report.SourceRef {
	if e == nil {
		return nil
	}

	return e.SourceRef(s)
}

// descendants slices the sorted namespace with two prefix searches. Only the
// selected subtree is visited and charged against the interpretation budget.
func (n *namespace) descendants(name string) []string {
	prefix := name + "/"
	start := sort.SearchStrings(n.names, prefix)
	end := start + sort.Search(len(n.names)-start, func(i int) bool { return !strings.HasPrefix(n.names[start+i], prefix) })

	return n.names[start:end]
}

func (n *namespace) selectNames(name string) []string {
	if name == "." {
		// Captured paths are portable, but preserve the root selector's exclusion
		// of parent-relative names for caller-provided inventories as well.
		out := make([]string, 0, len(n.names))
		for _, key := range n.names {
			if !strings.HasPrefix(key, "../") {
				out = append(out, key)
			}
		}

		return out
	}

	children := n.descendants(name)
	if n.entries[name] == nil {
		return children
	}
	// An exact file sorts before its descendants, even if other sibling names
	// intervene. Those siblings must not enter the selected range.
	return append([]string{name}, children...)
}

func archiveNamespaceMember(role, extractor string) bool {
	return role == report.DerivedRoleArchiveMember && report.ArchiveMemberExtractor(extractor)
}
