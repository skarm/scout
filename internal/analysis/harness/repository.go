package harness

import (
	"context"
	"path"
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/metadata"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/report"
)

const (
	componentDeclaration          = "component"
	componentTask                 = "task"
	componentPermissions          = "permissions"
	componentServer               = "server"
	componentStep                 = "step"
	componentJob                  = "job"
	componentConfiguration        = "configuration"
	componentManifest             = "manifest"
	componentActionImplementation = "action_implementation"
	componentDebug                = "debug"
	componentContainerBuild       = "container_build"
	componentScript               = "script"
	componentContainer            = "container"
	componentHost                 = "host"
	componentLocalFile            = "local_file"
)

// RepositoryBuilder collects static declarations before binding local references.
// Only physical files are admitted. A second phase resolves against captured bytes.
type RepositoryBuilder struct {
	names          []string
	ctx            context.Context
	report         *report.Repository
	graph          report.ComponentGraph
	links          []repoLink
	labels         map[string]int
	documents      map[string]document.File
	requests       map[string][]repoContext
	scheduled      map[repoContext]bool
	queue          []repoContext
	occurrences    map[string]int
	projectedBytes int
	worktrees      map[string]bool
	operations     int
	stopped        bool
}

type repoLink struct {
	from                    int
	name, role, basis, base string
}

type repoFile struct {
	*RepositoryBuilder
	file                          artifact.File
	name, host, root, fingerprint string
	unit                          document.Unit
	folders                       map[string]string
	depth                         int
	selector                      string
	workspaceBase                 string
}

func NewRepositoryBuilder(ctx context.Context, r *report.Repository) *RepositoryBuilder {
	return &RepositoryBuilder{ctx: ctx, worktrees: map[string]bool{}, report: r, labels: map[string]int{}, documents: map[string]document.File{}, requests: map[string][]repoContext{}, scheduled: map[repoContext]bool{}, occurrences: map[string]int{}, graph: report.ComponentGraph{RequestedHost: report.HostAuto, FormatScope: report.RepositoryVersion, Limits: Limits()}}
}

func (b *RepositoryBuilder) step(ok bool) bool {
	if b.stopped {
		return false
	}

	b.operations++
	if !ok || b.ctx.Err() != nil || b.operations > maxGraphOperations {
		b.stopped = true
		b.graph.Issues = append(b.graph.Issues, report.HarnessIssue{Code: "repository_graph_limit", Status: report.OutcomePartial})
	}

	return !b.stopped
}

func repoRoot(name string) string {
	dir := path.Dir(name)
	for p := dir; p != "."; p = path.Dir(p) {
		switch path.Base(p) {
		case ".claude", ".cursor", ".github", ".codex", ".gemini", ".vscode", ".devcontainer", ".agents", ".opencode", ".kimi", ".kimi-code", ".openclaw", ".dsh", ".qwen", ".zcode", ".grok", ".claude-plugin", ".codex-plugin", ".cursor-plugin", ".plugin", ".kimi-plugin", ".grok-plugin", ".zcode-plugin":
			return path.Dir(p)
		}
	}

	return dir
}

func (b *RepositoryBuilder) interpret(d document.File, c repoContext) {
	a := d.Artifact()
	m := a.Metadata()

	const maxProjectedBytes = 64 << 20

	b.projectedBytes += len(a.Content())
	if !b.step(b.projectedBytes <= maxProjectedBytes) {
		return
	}

	f := repoFile{RepositoryBuilder: b, file: a, name: m.Path, host: c.host, root: c.base, fingerprint: m.SHA256, depth: c.depth}
	before := len(b.report.Entries)

	if m.Kind != report.FileKindText {
		f.invalid("non_text_declaration")
		return
	}

	if kind := artifact.RepositoryOpenCodeEntry(m.Path); kind != "" && path.Ext(m.Path) != ".json" && c.host == report.HostOpenCode {
		f.entry(nil, kind, "workspace_script", "installation_unknown", true)
		f.script(d)

		return
	}

	if c.host == "local-script" {
		f.script(d)
		return
	}

	var root *jsonconfig.Node

	for _, u := range d.Units() {
		if u.Origin != "file" && u.Origin != "frontmatter" {
			continue
		}

		if tree, ok := u.Tree.(parse.JSONTree); ok && tree.Root != nil {
			root = tree.Root
			f.unit = u

			break
		}
	}

	switch path.Ext(m.Path) {
	case ".md", ".mdc", ".cursorrules":
		f.instruction(d, root)
	default:
		if root == nil || root.Kind != jsonconfig.KindObject {
			f.invalid("configuration_mapping_unavailable")
			return
		}

		f.fingerprint = metadata.CanonicalHash(root)
		f.config(root)
	}

	if before == len(b.report.Entries) && !b.stopped {
		f.entry(nil, componentConfiguration, "declared", "potential", false)
	}
}

func (f *repoFile) invalid(reason string) {
	i := f.entry(nil, componentConfiguration, "unknown", "unknown", false)
	f.gap(i, reason)
}

func (f *repoFile) gap(i int, reason string) {
	if i >= 0 && f.report.Entries[i].Gap == "" {
		f.report.Entries[i].Gap = reason
	}
}

func (f *repoFile) entry(n *jsonconfig.Node, kind, event, condition string, review bool) int {
	start, end := 0, len(f.file.Content())
	gap := ""

	if n != nil {
		s, err := f.unit.View.Original(n.Span)
		if err != nil || s.Start < 0 || s.End > end || s.End < s.Start {
			gap = "source_mapping_failed"
		} else {
			start, end = s.Start, s.End
		}
	}

	i := f.span(start, end, kind, event, condition, review, gap)
	if i >= 0 && n != nil && (kind == componentTask || kind == componentPermissions || kind == componentServer || kind == componentStep || kind == componentJob || kind == componentWorkflow) {
		f.report.Entries[i].Fingerprint = metadata.CanonicalHash(n)
	}

	return i
}

func (f *repoFile) span(start, end int, kind, event, condition string, review bool, gap string) int {
	i := len(f.report.Entries)
	if !f.step(i < maxComponents) {
		return -1
	}

	group := identity(f.name, f.root, f.host, kind, event, f.selector)
	key := identity(group, strconv.Itoa(f.occurrences[group]))
	f.occurrences[group]++
	m := f.file.Metadata()
	id := identity(key, m.SHA256, strconv.Itoa(start), strconv.Itoa(i))
	spanHash := m.SHA256

	if start != 0 || end != len(f.file.Content()) {
		spanHash = artifact.Hash([]byte(f.file.Content()[start:end]))
	}

	src := &report.SourceRef{Path: f.name, SHA256: m.SHA256, ByteStart: start, ByteEnd: end, SpanSHA256: spanHash}
	f.graph.Components = append(f.graph.Components, report.Component{ID: id, Path: f.name, Host: f.host, Kind: kind, Activation: condition, Source: src})
	f.report.Entries = append(f.report.Entries, report.RepositoryEntry{ID: id, Key: key, Root: f.root, Fingerprint: f.fingerprint, Event: event, Condition: condition, Review: review, Gap: gap})

	return i
}

func repoPath(base, name string) (string, bool) {
	if name == "" || strings.ContainsAny(name, "\\:\x00$*?{}") || path.IsAbs(name) || strings.Contains(name, "//") {
		return "", false
	}

	p := path.Join(base, name)

	return p, p != "." && p != ".." && !strings.HasPrefix(p, "../") && len(p) <= report.MaxArtifactPathBytes
}

func (f *repoFile) local(i int, base, name, role, basis string) {
	p, ok := repoPath(base, name)
	if !ok {
		f.gap(i, "unknown_local_path")
		return
	}

	if i < 0 {
		return
	}

	if f.worktree(f.name) != f.worktree(p) {
		f.gap(i, "different_worktree")
		return
	}

	if !f.step(len(f.links) < maxReferences) {
		return
	}

	f.links = append(f.links, repoLink{from: i, name: p, role: role, basis: basis, base: base})
	f.follow(i, base, p, role)
}

func (f *repoFile) link(i int, name, role, basis string) {
	if i < 0 || !f.step(len(f.links) < maxReferences) {
		return
	}

	f.links = append(f.links, repoLink{from: i, name: name, role: role, basis: basis})
}

func (b *RepositoryBuilder) Finish(inventory []report.File) report.ComponentGraph {
	files := map[string]report.File{}
	for _, m := range inventory {
		files[m.Path] = m
	}

	b.overrides(files)

	// A full declaration or reference collector stops discovery. Bind what
	// was already queued, retaining the issue and the shared operation count.
	if b.ctx.Err() == nil && b.operations < maxGraphOperations {
		b.stopped = false
	}

	b.bindLinks(files)
	b.dependencyCycles()
	b.report.Groups = report.SharedRepositoryTargets(b.graph)

	return b.graph
}

func (b *RepositoryBuilder) bindLinks(files map[string]report.File) {
	nodes := map[string]string{}

	for j, l := range b.links {
		if !b.step(true) {
			break
		}

		from := b.graph.Components[l.from]

		m := files[l.name]
		if l.role == "uses" && m.Path == "" && path.Base(l.name) == "action.yml" {
			alt := strings.TrimSuffix(l.name, ".yml") + ".yaml"
			if files[alt].Path != "" {
				l.name = alt
				m = files[alt]
			}
		}

		to := nodes[l.name]
		if l.role == "depends_on" {
			if k, ok := b.labels[l.name]; ok && k >= 0 {
				to = b.graph.Components[k].ID
			}
		} else if to == "" && m.Status == report.CaptureCaptured {
			if !b.step(len(b.graph.Components) < maxComponents) {
				break
			}

			to = identity("file", m.Path, m.SHA256)
			nodes[m.Path] = to
			src := &report.SourceRef{Path: m.Path, SHA256: m.SHA256, ByteEnd: int(m.Size), SpanSHA256: m.SHA256}
			b.graph.Components = append(b.graph.Components, report.Component{ID: to, Path: m.Path, Source: src, Kind: componentLocalFile, Host: "worktree", Activation: "referenced"})
		}

		id := identity(from.ID, to, l.role, strconv.Itoa(j))

		ref := report.ComponentReference{ID: id, ComponentID: from.ID, TargetID: to, Kind: l.role, Source: from.Source, Status: report.ReferenceResolved, Reason: "local_static"}
		if to == "" {
			ref.Status = report.ReferenceUnresolved

			ref.Reason = report.ReferenceReasonHandlerNotCaptured
			if m.Reason != "" {
				ref.Reason = m.Reason
			}

			if l.role == "depends_on" {
				ref.Reason = "task_missing_or_ambiguous"
			}

			b.report.Entries[l.from].Gap = ref.Reason
		} else {
			b.graph.Edges = append(b.graph.Edges, report.ComponentEdge{ID: id, From: from.ID, To: to, Source: from.Source, Relation: l.role, Basis: l.basis, ResolutionBase: l.base, Confidence: repoConfidence(l.role), Activation: from.Activation})
		}

		b.graph.References = append(b.graph.References, ref)
	}

	b.report.Targets = len(nodes)
}

func repoConfidence(role string) string {
	switch role {
	case "model_instruction":
		return "inferred_request"
	case "data":
		return "candidate_argument"
	case "implementation":
		return "literal_under_declared_base"
	default:
		return "explicit_declaration"
	}
}

func (b *RepositoryBuilder) overrides(files map[string]report.File) {
	for i := range b.report.Entries {
		b.inherited(i, files)

		n := &b.graph.Components[i]
		if n.Host == report.HostCodex && path.Base(n.Path) == "AGENTS.md" && files[path.Join(path.Dir(n.Path), "AGENTS.override.md")].Size > 0 {
			b.report.Entries[i].Condition = "overridden_in_directory"
			n.Activation = "overridden_in_directory"
			b.report.Entries[i].Review = false
		}
	}
}

func (b *RepositoryBuilder) dependencyCycles() {
	deps := map[string][]string{}
	paths := map[string]string{}

	for _, c := range b.graph.Components {
		paths[c.ID] = "file:" + c.Path
	}

	// Task references are declaration-to-declaration. Imports and workflow
	// calls continue through declarations in the referenced file.
	for _, e := range b.graph.Edges {
		switch e.Relation {
		case "depends_on":
			deps[e.From] = append(deps[e.From], e.To)
		case "import", "uses", "script_import", "script_call":
			from, to := paths[e.From], paths[e.To]
			deps[from] = append(deps[from], to)
			deps[e.From] = append(deps[e.From], to)
		}
	}

	seen := map[string]int{}

	var visit func(string) bool

	visit = func(id string) bool {
		if seen[id] != 0 {
			return seen[id] == 1
		}

		seen[id] = 1
		for _, to := range deps[id] {
			if visit(to) {
				return true
			}
		}

		seen[id] = 2

		return false
	}
	for i, e := range b.report.Entries {
		if visit(e.ID) {
			reason := "task_cycle"
			if e.Event == "import" || e.Event == "uses_local" || e.Event == "script_import" || e.Event == "script_call" {
				reason = "dependency_cycle"
			}

			b.report.Entries[i].Gap = reason

			return
		}
	}
}
