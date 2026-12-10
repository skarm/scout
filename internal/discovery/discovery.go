// Package discovery inventories local agent components without executing them.
package discovery

import (
	"cmp"
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
)

const (
	codeCancelled = "cancelled"
)

const codeEntryLimit = "entry_limit"

const (
	defaultEntries = 10000
	defaultDepth   = 12
	defaultBytes   = 8 << 20
	maxEntries     = 100000
	maxDepth       = 32
	maxBytes       = 64 << 20
	maxProjects    = 32
)

const discoverySchema = "scout.environment/v1"

// Options selects operator-owned roots. Configuration cannot expand these roots.
type Options struct {
	Home, CodexHome, ClaudeHome string
	CursorHome, CopilotHome     string
	OpenCodeHome, GeminiHome    string
	OpenClawHome, GrokHome      string
	DeepSeekHome                string
	ZCodeHome, QwenHome         string
	KimiHome                    string
	Agent                       string
	Projects                    []string
	System                      bool
	MaxEntries, MaxDepth        int
	MaxBytes                    int64
	boundRoots                  map[string]string
	projectBoundaries           map[string]string
}

// DefaultOptions selects all agents and bounded discovery of known locations.
// Projects and environment overrides are supplied explicitly by the caller.
func DefaultOptions(home string) Options {
	return Options{Home: home, Agent: AllAgents, System: true, MaxEntries: defaultEntries, MaxDepth: defaultDepth, MaxBytes: defaultBytes}
}

// Snapshot is an inventory, not evidence that a component is active or safe.
// Complete concerns only the documented on-disk discovery surface.
type Snapshot struct {
	Schema      string       `json:"schema"`
	Complete    bool         `json:"complete"`
	Components  []Component  `json:"components"`
	Sources     []Source     `json:"sources"`
	Targets     []string     `json:"scan_targets"`
	Enablement  []Enablement `json:"enablement"`
	Issues      []Issue      `json:"issues"`
	Limitations []string     `json:"limitations"`
	Selection   *Selection   `json:"selection,omitempty"`
	// Coverage describes this live run and is published by discover outside strict checkpoint JSON.
	Coverage *Coverage `json:"-"`

	protectedInputs []string
	boundRoots      map[string]string
}

// ProtectedInputs returns local boundaries for report publication, including
// selected configuration locations that discovery could not read. These guards
// belong to this in-memory discovery run and are not imported from inventory JSON.
func (s Snapshot) ProtectedInputs() []string {
	return append(slices.Clone(s.protectedInputs), s.Targets...)
}

// Component records one declaration. Names and paths are untrusted metadata.
// State is the local declaration's enabled/disabled/unknown value, never runtime state.
type Component struct {
	Agent   string `json:"agent"`
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Scope   string `json:"scope"`
	Path    string `json:"path"`
	Source  string `json:"source"`
	Key     string `json:"key,omitempty"`
	State   string `json:"state"`
	Plugin  string `json:"plugin,omitempty"`
	Project string `json:"project,omitempty"`
}

// Source identifies exact bytes read for a configuration or manifest.
type Source struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Issue records a missing part of discovery without copying configuration values.
type Issue struct {
	Code string `json:"code"`
	Path string `json:"path"`
}

// Enablement retains a setting independently of runtime precedence and loading.
// Selector is a plugin identifier, skill path or MCP name, not executable input.
type Enablement struct {
	Agent    string `json:"agent"`
	Kind     string `json:"kind"`
	Selector string `json:"selector"`
	State    string `json:"state"`
	Source   string `json:"source"`
	Key      string `json:"key"`
	Scope    string `json:"scope"`
	Project  string `json:"project,omitempty"`
}

type builder struct {
	ctx                        context.Context
	options                    Options
	agents                     []agentLayout
	out                        Snapshot
	entries                    int
	bytes                      int64
	stopped                    bool
	seen                       map[Component]bool
	sources                    map[string]string
	projectVisits              map[string]bool
	sourcePaths                sourcePathAliases
	protected                  map[string]bool
	projectRoots, projectNames []string
	coverageKeys               []coverageKey
	coverageGaps               map[coverageKey][]string
}

// Discover reads only selected homes, selected project ancestors and fixed system
// locations. It never runs commands, contacts MCP servers or loads Scout settings.
// Operational failures retain a partial Snapshot; invalid options return no inventory.
func Discover(ctx context.Context, options Options) (Snapshot, error) {
	agents := selectedAgents(options.Agent)
	if ctx == nil || options.Home == "" || len(agents) == 0 ||
		options.MaxEntries < 1 || options.MaxEntries > maxEntries || options.MaxDepth < 1 || options.MaxDepth > maxDepth ||
		options.MaxBytes < 1 || options.MaxBytes > maxBytes || len(options.Projects) > maxProjects {
		return Snapshot{}, errors.New("invalid discovery options")
	}

	b := &builder{ctx: ctx, options: options, agents: agents, seen: map[Component]bool{}, sources: map[string]string{}, projectVisits: map[string]bool{}, out: Snapshot{
		Schema: discoverySchema, Complete: true,
		boundRoots: options.boundRoots,
		Components: []Component{}, Sources: []Source{}, Targets: []string{}, Issues: []Issue{}, Enablement: []Enablement{},
		Limitations: []string{
			"On-disk declarations only; activation, precedence, approvals and runtime tool availability are not resolved.",
			"Only selected projects and known local locations are searched; saved project paths and external references are not followed.",
			"Plugin caches may include disabled or obsolete versions. Cloud, MDM, CLI overrides, linked skills and MCP bundle extraction are outside discovery coverage.",
			"Scan targets are configuration files and skill/plugin roots, including disabled declarations; discovery is not a transactional filesystem snapshot.",
		},
	}}
	b.coverageGaps = make(map[coverageKey][]string)
	b.protectLocations()
	b.prepareProjects()
	b.user()
	b.projects()

	if options.System {
		b.system()
	}

	b.out.Coverage = b.summarizeCoverage()

	return b.finish()
}

func (b *builder) issue(code, name string) {
	b.out.Complete = false
	b.coverageGap(code)

	issue := Issue{Code: code, Path: name}
	if !slices.Contains(b.out.Issues, issue) {
		b.out.Issues = append(b.out.Issues, issue)
	}
}

func (b *builder) step(name string) bool {
	if b.stopped || b.ctx.Err() != nil {
		return false
	}

	b.entries++
	if b.entries > b.options.MaxEntries {
		b.stopped = true
		b.issue(codeEntryLimit, name)

		return false
	}

	return true
}

func (b *builder) add(c Component) {
	if !b.seen[c] {
		b.seen[c] = true
		b.out.Components = append(b.out.Components, c)
	}
}

func (b *builder) target(name string) {
	if !slices.Contains(b.out.Targets, name) {
		b.out.Targets = append(b.out.Targets, name)
	}
}

func (b *builder) finish() (Snapshot, error) {
	slices.SortFunc(b.out.Components, func(a, c Component) int {
		return cmp.Or(cmp.Compare(a.Agent, c.Agent), cmp.Compare(a.Scope, c.Scope), cmp.Compare(a.Source, c.Source), cmp.Compare(a.Key, c.Key), cmp.Compare(a.Path, c.Path), cmp.Compare(a.Kind, c.Kind))
	})
	slices.SortFunc(b.out.Sources, func(a, c Source) int { return cmp.Compare(a.Path, c.Path) })
	slices.SortFunc(b.out.Issues, func(a, c Issue) int { return cmp.Or(cmp.Compare(a.Path, c.Path), cmp.Compare(a.Code, c.Code)) })
	slices.SortFunc(b.out.Enablement, func(a, c Enablement) int {
		return cmp.Or(cmp.Compare(a.Agent, c.Agent), cmp.Compare(a.Source, c.Source), cmp.Compare(a.Key, c.Key))
	})
	slices.Sort(b.out.Targets)
	slices.Sort(b.out.protectedInputs)

	if err := b.compactTargets(); err != nil {
		b.issue(codeCancelled, "")
		return b.out, err
	}

	return b.out, nil
}

func (b *builder) compactTargets() error {
	targets := make([]string, 0, len(b.out.Targets))

	roots := make(map[string]bool, len(b.out.Targets))
	for _, name := range b.out.Targets {
		if err := b.ctx.Err(); err != nil {
			return err
		}

		// Sorted paths put each parent before its descendants. Looking up
		// ancestors avoids comparing every pair of independent scan roots.
		if !coveredBy(roots, name) {
			targets = append(targets, name)
			roots[name] = true
		}
	}

	if err := b.ctx.Err(); err != nil {
		return err
	}

	b.out.Targets = targets

	return nil
}

func within(root, name string) bool {
	rel, err := filepath.Rel(root, name)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
