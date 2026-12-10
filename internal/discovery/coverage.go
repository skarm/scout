package discovery

import (
	"runtime"
	"slices"

	"github.com/skarm/scout/report"
)

// Coverage describes the on-disk inventory performed by this discovery run.
type Coverage struct {
	// OS is the Go operating system identifier of the host running discovery.
	OS string `json:"os"`
	// Clients lists only the selected discovery layouts.
	Clients []ClientCoverage `json:"clients"`
}

// ClientCoverage records evidence limits and optional scope detail for one client.
type ClientCoverage struct {
	// Agent identifies the discovery layout.
	Agent string `json:"agent"`
	// StateBasis describes the source of reported component states.
	StateBasis string `json:"state_basis"`
	// ConfigurationPrecedence records whether effective configuration was resolved.
	ConfigurationPrecedence string `json:"configuration_precedence"`
	// PrecedenceReasons identifies missing context relevant to the client's documented rules.
	PrecedenceReasons []string `json:"precedence_reasons,omitempty"`
	// RuntimeTools records whether live tool availability was checked.
	RuntimeTools string `json:"runtime_tools"`
	// Reason explains why scope detail is unavailable, when applicable.
	Reason string `json:"reason,omitempty"`
	// Scopes contains detail for Codex and Claude Code.
	Scopes []ScopeCoverage `json:"scopes,omitempty"`
}

// ScopeCoverage records the known search surface of one installation scope.
type ScopeCoverage struct {
	// Scope is system, user, project, or plugin.
	Scope string `json:"scope"`
	// Root is the known platform-specific system root, if applicable.
	Root string `json:"root,omitempty"`
	// SkippedOrigins lists omitted installation scopes that can contain plugins.
	SkippedOrigins []ScopeSkip `json:"skipped_origins,omitempty"`
	// Kinds reports each tracked component type in this scope.
	Kinds []KindCoverage `json:"kinds"`
}

// ScopeSkip describes an installation scope excluded from the run.
type ScopeSkip struct {
	// Scope identifies the excluded origin.
	Scope string `json:"scope"`
	// Reason is the stable code for the exclusion.
	Reason string `json:"reason"`
}

// KindCoverage summarizes evidence and gaps for one component type.
type KindCoverage struct {
	// Kind identifies the component type.
	Kind string `json:"kind"`
	// Status is checked, empty, skipped, unsupported, or partial.
	Status string `json:"status"`
	// Declarations counts discovered components.
	Declarations int `json:"declarations"`
	// Settings counts separate enablement records.
	Settings int `json:"settings"`
	// Reasons contains stable exclusion or issue codes.
	Reasons []string `json:"reasons,omitempty"`
}

type coverageKey struct{ agent, scope, kind string }

func detailedCoverage(agent string) bool {
	return agent == report.HostCodex || agent == report.HostClaudeCode
}

func coverageKinds(agent, scope string) []string {
	if agent == report.HostCodex {
		if scope == "plugin" {
			return []string{kindMCPServer, kindHook, "plugin", "skill"}
		}

		return []string{kindMCPServer, "plugin", "skill"}
	}

	switch scope {
	case "system":
		return []string{kindMCPServer, kindHook, "plugin"}
	case "plugin":
		return []string{kindMCPServer, "plugin", "skill"}
	default:
		return []string{kindMCPServer, kindHook, "plugin", "skill", "command"}
	}
}

func (b *builder) openUser(root, agent string, required, agentHome bool, visit func(*tree)) {
	var keys []coverageKey

	switch {
	case agentHome:
		keys = []coverageKey{{agent, "user", ""}, {agent, "plugin", ""}}
		if agent == report.HostClaudeCode {
			keys = append(keys, coverageKey{agent, "project", kindMCPServer})
		}
	case agent == report.HostCodex:
		keys = []coverageKey{{agent, "user", "skill"}, {agent, "plugin", ""}}
	case agent == report.HostClaudeCode:
		// The ordinary home still contributes .claude.json with a relocated agent home.
		keys = []coverageKey{{agent, "user", kindMCPServer}, {agent, "project", kindMCPServer}}
	}

	defer b.trackCoverage(keys...)()

	b.open(root, agent, "user", required, visit)
}

func (b *builder) trackProjectCoverage() func() {
	if len(b.options.Projects) == 0 {
		return b.trackCoverage()
	}

	keys := make([]coverageKey, 0, len(b.agents)*2)
	for _, agent := range b.agents {
		keys = append(keys, coverageKey{agent.id, "project", ""}, coverageKey{agent.id, "plugin", ""})
	}

	return b.trackCoverage(keys...)
}

// Each discovery operation attributes issues to the lanes it can affect. An
// empty kind applies to all documented kinds in the given scope.
func (b *builder) trackCoverage(keys ...coverageKey) func() {
	previous := b.coverageKeys
	b.coverageKeys = keys

	return func() {
		// A budget stop or cancellation can also skip later probes in this operation.
		if b.stopped {
			b.coverageGap(codeEntryLimit)
		}

		if b.ctx.Err() != nil {
			b.coverageGap(codeCancelled)
		}

		b.coverageKeys = previous
	}
}

func (t *tree) trackKinds(kinds ...string) func() {
	keys := make([]coverageKey, 0, len(kinds)+1)
	for _, kind := range kinds {
		keys = append(keys, coverageKey{t.agent, t.scope, kind})
	}

	if t.infersPlugin {
		// Without a manifest, finding a default component establishes the plugin.
		keys = append(keys, coverageKey{t.agent, "plugin", "plugin"})
	}

	return t.b.trackCoverage(keys...)
}

func (t *tree) trackSkillSearch() func() {
	if t.plugin == "" {
		// Standalone skills can contain a plugin manifest at the skill root.
		return t.b.trackCoverage(coverageKey{t.agent, t.scope, "skill"}, coverageKey{t.agent, "plugin", ""})
	}

	return t.trackKinds("skill")
}

func (b *builder) coverageGap(reason string) {
	for _, key := range b.coverageKeys {
		if detailedCoverage(key.agent) && !slices.Contains(b.coverageGaps[key], reason) {
			b.coverageGaps[key] = append(b.coverageGaps[key], reason)
		}
	}
}

func (b *builder) summarizeCoverage() *Coverage {
	coverage := &Coverage{OS: runtime.GOOS, Clients: make([]ClientCoverage, 0, len(b.agents))}
	counts := make(map[coverageKey]int)
	settings := make(map[coverageKey]int)

	for _, c := range b.out.Components {
		counts[coverageKey{c.Agent, c.Scope, c.Kind}]++
	}

	for _, e := range b.out.Enablement {
		settings[coverageKey{e.Agent, e.Scope, e.Kind}]++
	}

	for _, layout := range b.agents {
		client := ClientCoverage{
			Agent: layout.id, StateBasis: "declared_only",
			ConfigurationPrecedence: "unresolved", RuntimeTools: "not_checked",
		}
		if detailedCoverage(layout.id) {
			client.Scopes = b.coverageScopes(layout, counts, settings)
			client.PrecedenceReasons = b.precedenceReasons(layout.id)
		} else {
			client.Reason = "detailed_coverage_unavailable"
		}

		coverage.Clients = append(coverage.Clients, client)
	}

	return coverage
}

func (b *builder) precedenceReasons(agent string) []string {
	reasons := []string{"managed_sources_not_fully_read", "session_overrides_not_read"}
	if len(b.options.Projects) == 0 {
		return reasons
	}

	if agent == report.HostCodex {
		return append(reasons, "project_trust_not_checked")
	}

	return append(reasons, "project_mcp_approvals_not_resolved")
}

func (b *builder) coverageScopes(layout agentLayout, counts, settings map[coverageKey]int) []ScopeCoverage {
	scopes := make([]ScopeCoverage, 0, 4)

	var skippedOrigins []ScopeSkip

	for _, scope := range []string{"system", "user", "project", "plugin"} {
		row := ScopeCoverage{Scope: scope}
		skip := b.coverageSelection(layout, &row)

		if skip != "" && (scope == "project" || scope == "system" && layout.id == report.HostCodex) {
			skippedOrigins = append(skippedOrigins, ScopeSkip{Scope: scope, Reason: skip})
		}

		if scope == "plugin" {
			row.SkippedOrigins = skippedOrigins
		}

		supported := coverageKinds(layout.id, scope)

		for _, kind := range []string{"command", kindHook, kindMCPServer, "plugin", "skill"} {
			key := coverageKey{layout.id, scope, kind}
			entry := KindCoverage{Kind: kind, Declarations: counts[key], Settings: settings[key]}
			entry.Status, entry.Reasons = b.coverageStatus(key, skip, slices.Contains(supported, kind), entry.Declarations+entry.Settings)
			row.Kinds = append(row.Kinds, entry)
		}

		scopes = append(scopes, row)
	}

	return scopes
}

func (b *builder) coverageSelection(layout agentLayout, row *ScopeCoverage) string {
	switch row.Scope {
	case "system":
		row.Root = layout.systemRoot()

		if !b.options.System {
			return "system_disabled"
		}
	case "project":
		if len(b.options.Projects) == 0 {
			return "no_project_selected"
		}
	}

	return ""
}

func (b *builder) coverageStatus(key coverageKey, skip string, supported bool, count int) (string, []string) {
	if !supported {
		return "unsupported", []string{"kind_not_in_scope"}
	}

	if skip != "" {
		return "skipped", []string{skip}
	}

	if gaps := b.coverageReasons(key); len(gaps) != 0 {
		return "partial", gaps
	}

	if count == 0 {
		return "empty", []string{"no_declarations"}
	}

	return "checked", nil
}

func (b *builder) coverageReasons(key coverageKey) []string {
	reasons := slices.Concat(b.coverageGaps[coverageKey{key.agent, key.scope, ""}], b.coverageGaps[key])
	slices.Sort(reasons)

	return slices.Compact(reasons)
}
