package report

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"unicode/utf8"
)

const (
	// RepositoryScopeFull includes the entire worktree.
	RepositoryScopeFull = "full"
	// RepositoryScopeActivation limits capture to entry points and local dependencies.
	RepositoryScopeActivation = "activation"
	// MaxRepositoryProjectBytes bounds project identifiers in plans, records and exceptions.
	MaxRepositoryProjectBytes = 128
	// RepositoryHashOnly identifies a file hashed without content analysis.
	RepositoryHashOnly = "hash_only"
)

const (
	// RepositoryVersion identifies the repository evidence schema.
	RepositoryVersion = "scout.repository/v1"
	// RepositoryAdapter identifies the static interpretation rules for compatible comparisons.
	RepositoryAdapter = "static-worktree/1"
	// RepositoryDeltaVersion identifies the repository comparison contract.
	RepositoryDeltaVersion = "repository-delta/v2"
)

const (
	// TaskRepositoryInventory records worktree enumeration.
	TaskRepositoryInventory = "repository_inventory"
	// TaskRepositoryCorrelation records static graph construction.
	TaskRepositoryCorrelation = "repository_correlation"
	// TaskStaticDeclaration records analysis of a single repository declaration.
	TaskStaticDeclaration = "static_declaration"
)

// RelationDependsOn connects a repository task to another task it requires.
const RelationDependsOn = "depends_on"

// RepositoryPlan describes the caller-selected static contract.
type RepositoryPlan struct {
	// Adapter pins the static interpretation rules.
	Adapter string `json:"adapter"`
	// Publisher names the organization issuing the optional package.
	Publisher string `json:"publisher,omitempty"`
	// PackVersion is the pinned package revision.
	PackVersion int `json:"pack_version,omitempty"`
	// KeySHA256 binds the external verification key.
	KeySHA256 string `json:"key_sha256,omitempty"`
	// Pack is the selected package digest.
	Pack string `json:"pack,omitempty"`
	// PackExpires is the package expiry in Unix seconds.
	PackExpires int64 `json:"pack_expires,omitempty"`
	// Version identifies the repository schema.
	Version string `json:"version"`
	// Scope selects full or activation coverage.
	Scope string `json:"scope"`
	// Base describes the assumed path resolution rules.
	Base string `json:"base"`
	// Boundary describes exclusions from the static check.
	Boundary string `json:"boundary"`
	// Project is an optional operator-supplied identity.
	Project string `json:"project,omitempty"`
}

// RepositoryMatch records one exact match against the selected offline package.
type RepositoryMatch struct {
	// ExceptionUntil is the exception expiry in Unix seconds, or zero when absent.
	ExceptionUntil int64 `json:"exception_until,omitempty"`
	// ExceptionID identifies the applicable signed exception, if any.
	ExceptionID string `json:"exception_id,omitempty"`
	// Confidence is the publisher's assessment of the indicator.
	Confidence string `json:"confidence,omitempty"`
	// Campaign is an optional grouping supplied by the publisher.
	Campaign string `json:"campaign,omitempty"`
	// ID identifies the matching indicator.
	ID string `json:"id"`
	// Kind identifies the indicator type.
	Kind string `json:"kind"`
	// Path locates the match relative to the worktree.
	Path string `json:"path"`
	// ComponentID identifies the associated declaration when available.
	ComponentID string `json:"component_id,omitempty"`
}

// Repository contains only static declarations and inventory evidence.
type Repository struct {
	// Worktrees lists the detected worktree boundaries.
	Worktrees []string `json:"worktrees,omitempty"`
	// Groups collects references to shared targets.
	Groups []RepositoryGroup `json:"groups,omitempty"`
	// Matches records indicator matches, including exceptions.
	Matches []RepositoryMatch `json:"matches,omitempty"`
	// Version identifies the repository schema.
	Version string `json:"version"`
	// Scope records the selected coverage mode.
	Scope string `json:"scope"`
	// IndexSHA256 binds the enumerated regular file paths.
	IndexSHA256 string `json:"index_sha256"`
	// GitExcluded counts excluded Git storage entries.
	GitExcluded int `json:"git_excluded"`
	// Outside counts files outside the selected coverage.
	Outside int `json:"outside"`
	// Enumerated reports whether path enumeration completed.
	Enumerated bool `json:"enumerated"`
	// Entries lists static declarations in graph order.
	Entries []RepositoryEntry `json:"entries"`
	// Targets counts distinct local file nodes reached by references.
	Targets int `json:"targets"`
	// Integrity records integrity-only observations.
	Integrity []RepositoryIntegrity `json:"integrity,omitempty"`
	// Previous identifies the prior review record when supplied.
	Previous string `json:"previous,omitempty"`
	// Changes compares this observation with the prior review record.
	Changes *RepositoryDelta `json:"changes,omitempty"`
}

// RepositoryGroup lists components that share one target.
type RepositoryGroup struct {
	// TargetID identifies the shared graph node.
	TargetID string `json:"target_id"`
	// Sources lists the referring components.
	Sources []string `json:"sources"`
}

// RepositoryIntegrity describes one integrity-only observation.
type RepositoryIntegrity struct {
	// Path locates the file relative to the worktree.
	Path string `json:"path"`
	// Size is the file length in bytes.
	Size int64 `json:"size"`
	// SHA256 is the content digest when available.
	SHA256 string `json:"sha256,omitempty"`
	// Status records the integrity check outcome.
	Status string `json:"status"`
}

// RepositoryEntry binds a stable logical declaration to this graph's component.
type RepositoryEntry struct {
	// Order records the declared ordering when present.
	Order string `json:"order,omitempty"`
	// Signals lists derived static properties.
	Signals []string `json:"signals,omitempty"`
	// Scopes lists the declared scopes.
	Scopes []string `json:"scopes,omitempty"`
	// DomainSHA256 binds a normalized host name without storing its text.
	DomainSHA256 string `json:"domain_sha256,omitempty"`
	// ID joins the entry to its graph component.
	ID string `json:"id"`
	// Key identifies this logical occurrence across observations.
	Key string `json:"key"`
	// Fingerprint binds the interpreted declaration content.
	Fingerprint string `json:"fingerprint"`
	// Root identifies the enclosing worktree.
	Root string `json:"root"`
	// Event describes the potential activation event.
	Event string `json:"event"`
	// Condition records the static condition assessment.
	Condition string `json:"condition"`
	// External reports a reference outside local implementation coverage.
	External bool `json:"external,omitempty"`
	// Review requests operator review.
	Review bool `json:"review,omitempty"`
	// Gap explains an unresolved obligation when present.
	Gap string `json:"gap,omitempty"`
}

// RepositoryDelta separates file differences from changes to declarations.
type RepositoryDelta struct {
	// Version identifies the comparison schema.
	Version string `json:"version"`
	// Files lists changed paths once each.
	Files []string `json:"files,omitempty"`
	// Changes lists declaration and dependency changes.
	Changes []RepositoryChange `json:"changes,omitempty"`
}

// RepositoryChange records one difference between observations.
type RepositoryChange struct {
	// Key identifies the affected logical occurrence.
	Key string `json:"key"`
	// Declaration locates the affected declaration.
	Declaration string `json:"declaration"`
	// Kind classifies the difference.
	Kind string `json:"kind"`
	// Target identifies the affected dependency when applicable.
	Target string `json:"target,omitempty"`
}

func validateRepository(run Run) error {
	plan := run.Plan.Repository
	if plan != nil && (plan.Adapter != RepositoryAdapter || plan.Version != RepositoryVersion) {
		return errors.New("unknown repository contract")
	}

	if plan != nil && (len(plan.Project) > MaxRepositoryProjectBytes || !utf8.ValidString(plan.Project)) {
		return errors.New("invalid repository project identity")
	}

	for _, t := range run.Targets {
		a := t.Analysis
		if plan == nil {
			if a.Repository != nil || a.Inspection.Repository != nil {
				return errors.New("unexpected repository analysis")
			}

			continue
		}

		if t.State != RunComplete && a.Repository == nil {
			continue
		}

		r := a.Repository
		if a.Inspection.Repository == nil || *a.Inspection.Repository != *plan || r == nil || r.Scope != plan.Scope || plan.Version != r.Version || r.Changes != nil && !r.Changes.supportedVersion() || (r.Scope != RepositoryScopeFull && r.Scope != RepositoryScopeActivation) {
			return errors.New("repository contract mismatch")
		}

		if t.State == RunComplete {
			if err := validateRepositoryGraph(a); err != nil {
				return err
			}
		}
	}

	return validateRepositoryComparison(run)
}

func (d RepositoryDelta) supportedVersion() bool {
	return d.Version == RepositoryDeltaVersion || d.Version == "repository-delta/v1"
}

func validateRepositoryComparison(run Run) error {
	c := run.Comparison
	if c == nil || c.Repository == nil {
		if run.Plan.Repository != nil && run.Operation == CompareOperation && run.State == RunComplete {
			return errors.New("missing repository comparison")
		}

		return nil
	}

	if run.Plan.Repository == nil || !c.Repository.supportedVersion() || c.AlgorithmVersion != c.Repository.Version {
		return errors.New("invalid repository comparison contract")
	}

	return nil
}

func validateRepositoryInventory(a Analysis) error {
	r := a.Repository
	if !r.Enumerated || r.Outside < 0 || r.GitExcluded < len(r.Worktrees) || len(r.Integrity) > 0 || !validSHA256(r.IndexSHA256) || len(a.Components.Issues) > 0 || (r.Scope == RepositoryScopeFull && (len(a.Artifact.Files) == 0 || r.Outside != 0)) || (r.Previous == "") != (r.Changes == nil) {
		return errors.New("incomplete repository inventory")
	}

	return nil
}

func validateRepositoryGraph(a Analysis) error {
	if err := validateRepositoryInventory(a); err != nil {
		return err
	}

	r := a.Repository

	files := map[string]File{}

	for _, f := range a.Artifact.Files {
		if !validSHA256(f.SHA256) {
			return errors.New("invalid repository file hash")
		}

		files[f.Path] = f
	}

	valid := func(s *SourceRef) bool {
		if s == nil {
			return false
		}

		f, ok := files[s.Path]

		return ok && f.SHA256 == s.SHA256 && s.ByteStart >= 0 && s.ByteEnd >= s.ByteStart && int64(s.ByteEnd) <= f.Size && validSHA256(s.SpanSHA256)
	}

	nodes := map[string]bool{}
	for _, n := range a.Components.Components {
		if n.ID == "" || nodes[n.ID] || !valid(n.Source) || n.Path != n.Source.Path {
			return errors.New("invalid repository component")
		}

		nodes[n.ID] = true
	}

	tasks := map[string]int{}

	for _, t := range a.Validation.Tasks {
		if t.Required {
			tasks[t.Kind+t.ComponentID+t.ReferenceID]++
		}
	}

	if tasks[TaskRepositoryInventory] != 1 || tasks[TaskRepositoryCorrelation] != 1 {
		return errors.New("missing repository coverage")
	}

	for _, e := range r.Entries {
		if !nodes[e.ID] || e.Gap != "" || tasks[TaskStaticDeclaration+e.ID] != 1 || !validSHA256(e.Key) || !validSHA256(e.Fingerprint) || e.DomainSHA256 != "" && !validSHA256(e.DomainSHA256) {
			return errors.New("invalid static declaration")
		}

		delete(tasks, TaskStaticDeclaration+e.ID)
	}

	if err := validateRepositoryBindings(a, files); err != nil {
		return err
	}

	return validateRepositoryEdges(a, nodes, tasks, valid)
}

func validateRepositoryEdges(a Analysis, nodes map[string]bool, tasks map[string]int, valid func(*SourceRef) bool) error {
	r := a.Repository

	ids := map[string]ComponentEdge{}
	for _, e := range a.Components.Edges {
		if !nodes[e.From] || !nodes[e.To] || !valid(e.Source) || e.Confidence == "" || ids[e.ID].ID != "" || e.ID == "" {
			return errors.New("invalid repository edge")
		}

		ids[e.ID] = e
	}

	for _, ref := range a.Components.References {
		edge := ids[ref.ID]
		if edge.From != ref.ComponentID || edge.To != ref.TargetID || edge.Relation != ref.Kind || edge.Source == nil || ref.Source == nil || *edge.Source != *ref.Source {
			return errors.New("edge and reference mismatch")
		}

		delete(ids, ref.ID)

		if !nodes[ref.TargetID] || !nodes[ref.ComponentID] || ref.Status != ReferenceResolved || tasks["reference_resolution"+ref.ComponentID+ref.ID] != 1 || !valid(ref.Source) {
			return errors.New("unverified local dependency")
		}
	}

	if len(ids) != 0 || len(nodes) != len(r.Entries)+r.Targets {
		return errors.New("inconsistent repository graph")
	}

	return nil
}

func writeRepository(w io.Writer, a Analysis, delta *RepositoryDelta, md bool) {
	r := a.Repository
	if r == nil {
		return
	}

	q := strconv.QuoteToASCII
	if md {
		q = mdCode
	}

	gaps := 0

	for _, e := range r.Entries {
		if e.Gap != "" {
			gaps++
		}
	}

	_, _ = fmt.Fprintf(w, "\nRepository %s · declarations %d · local targets %d · unresolved declarations %d · outside selection %d · excluded Git stores %d\n\n", q(r.Scope), len(r.Entries), r.Targets, gaps, r.Outside, r.GitExcluded)
	if len(r.Entries) == 0 && r.Enumerated && a.Coverage.Completeness == Complete {
		_, _ = fmt.Fprintln(w, "No supported entry points found.")
	}

	if r.Previous != "" {
		_, _ = fmt.Fprintln(w, "Compared with operator approval", q(r.Previous))
	}

	if p := a.Inspection.Repository; p != nil && p.Pack != "" {
		_, _ = fmt.Fprintln(w, "Signed policy", q(p.Publisher), "version", p.PackVersion, q(p.Pack))
	}

	for _, m := range r.Matches {
		_, _ = fmt.Fprintln(w, "- Exact indicator match", q(m.ID), q(m.Kind), q(m.Path), q(m.Confidence))
		if m.ExceptionID != "" {
			_, _ = fmt.Fprintln(w, "  Scoped exception", q(m.ExceptionID), "until Unix", m.ExceptionUntil)
		}
	}

	if delta == nil && r.Changes == nil {
		_, _ = fmt.Fprintln(w, "No approved state supplied.")
	}

	if delta == nil {
		delta = r.Changes
	}

	writeSharedTargets(w, a, q)
	writeDeclarations(w, a, q)
	writeRepositoryDelta(w, delta, q)
	_, _ = fmt.Fprintln(w, "Static declarations only. Installation, trust and execution were not verified.")
}

func writeSharedTargets(w io.Writer, a Analysis, q func(string) string) {
	nodes := map[string]Component{}
	for _, n := range a.Components.Components {
		nodes[n.ID] = n
	}

	for j, g := range a.Repository.Groups {
		if j == 32 {
			_, _ = fmt.Fprintln(w, len(a.Repository.Groups)-j, "more shared targets in structured output")
			return
		}

		_, _ = fmt.Fprint(w, "- Shared target ", q(nodes[g.TargetID].Path), " · ", len(g.Sources), " declarations")
		for _, id := range g.Sources[:min(8, len(g.Sources))] {
			n := nodes[id]
			_, _ = fmt.Fprint(w, " ", q(n.Host), " ", q(n.Path))
		}

		if len(g.Sources) > 8 {
			_, _ = fmt.Fprint(w, " +", len(g.Sources)-8)
		}

		_, _ = fmt.Fprintln(w)
	}
}

func writeDeclarations(w io.Writer, a Analysis, q func(string) string) {
	r := a.Repository
	nodes := map[string]Component{}
	edges := map[string][]ComponentEdge{}

	for _, n := range a.Components.Components {
		nodes[n.ID] = n
	}

	for _, e := range a.Components.Edges {
		edges[e.From] = append(edges[e.From], e)
	}

	const maxDisplayedDeclarations = 64
	for i, x := range r.Entries {
		if i == maxDisplayedDeclarations {
			_, _ = fmt.Fprintf(w, "- %d additional declarations in structured output\n", len(r.Entries)-i)
			break
		}

		n := nodes[x.ID]
		if n.Source == nil {
			continue
		}

		_, _ = fmt.Fprintf(w, "- %s %s %s (%s) %s bytes %d..%d", q(n.Host), q(n.Kind), q(x.Event), q(x.Condition), q(n.Path), n.Source.ByteStart, n.Source.ByteEnd)
		for _, e := range edges[n.ID] {
			_, _ = fmt.Fprintf(w, " → %s %s (%s, %s)", q(e.Relation), q(nodes[e.To].Path), q(e.Basis), q(e.Confidence))
		}

		if x.Order != "" {
			_, _ = fmt.Fprint(w, " order ", q(x.Order))
		}

		for _, signal := range x.Signals {
			_, _ = fmt.Fprint(w, " ", q(signal))
		}

		for _, scope := range x.Scopes {
			_, _ = fmt.Fprint(w, " inherits ", q(scope))
		}

		if x.External {
			_, _ = fmt.Fprint(w, " [external runtime or service unverified]")
		}

		if x.Gap != "" {
			_, _ = fmt.Fprint(w, " gap ", q(x.Gap))
		}

		_, _ = fmt.Fprintln(w)
	}
}

func writeRepositoryDelta(w io.Writer, delta *RepositoryDelta, q func(string) string) {
	const maxChangesPerSection = 64
	if delta != nil {
		for _, f := range delta.Files[:min(maxChangesPerSection, len(delta.Files))] {
			_, _ = fmt.Fprintln(w, "- File change", q(f))
		}

		if hidden := max(0, len(delta.Files)-maxChangesPerSection) + max(0, len(delta.Changes)-maxChangesPerSection); hidden > 0 {
			_, _ = fmt.Fprintf(w, "- %d additional changes in structured output\n", hidden)
		}

		for _, c := range delta.Changes[:min(maxChangesPerSection, len(delta.Changes))] {
			_, _ = fmt.Fprintln(w, "- Change", q(c.Kind), q(c.Declaration), q(c.Target))
		}
	}
}

func repositorySARIF(a Analysis) []result {
	nodes := map[string]Component{}
	for _, n := range a.Components.Components {
		nodes[n.ID] = n
	}

	locate := func(src *SourceRef) location {
		length := src.ByteEnd - src.ByteStart
		return location{PhysicalLocation: physical{ArtifactLocation: artifactLocation{URI: sourceURI(src.Path)}, Region: &region{ByteOffset: &src.ByteStart, ByteLength: &length}}}
	}
	related := map[string][]location{}

	for _, e := range a.Components.Edges {
		if target := nodes[e.To]; target.Source != nil {
			related[e.From] = append(related[e.From], locate(target.Source))
		}
	}

	out := make([]result, 0, len(a.Repository.Entries))
	for _, e := range a.Repository.Entries {
		n := nodes[e.ID]
		if n.Source != nil {
			out = append(out, result{RuleID: "REPOSITORY-DECLARATION", Level: "note", Message: sarifMessage(n.Host + " " + e.Event + " (" + e.Condition + ")"), Locations: []location{locate(n.Source)}, RelatedLocations: related[e.ID], Properties: e})
		}
	}

	return out
}
