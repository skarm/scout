package update

import (
	"sort"

	"github.com/skarm/scout/report"
)

// RepositoryIndex is byte-free. Keys are independent of absolute paths and
// source offsets. Identical declarations are retained with their multiplicity.
type RepositoryIndex struct {
	Files        []report.File `json:"files"`
	Declarations []Declaration `json:"declarations"`
}

// Declaration is the stable, source-free identity used for approval comparisons.
type Declaration struct {
	// Context identifies an interpretation of a local script in its working directory.
	Context string `json:"context,omitempty"`
	// Invokes lists local reference contexts without expanding shared scripts per caller.
	Invokes      []string `json:"invokes,omitempty"`
	Key          string   `json:"key"`
	Fingerprint  string   `json:"fingerprint"`
	Path         string   `json:"path"`
	Kind         string   `json:"kind"`
	Event        string   `json:"event"`
	Condition    string   `json:"condition"`
	Host         string   `json:"host"`
	Calls        []string `json:"calls,omitempty"`
	Dependencies []string `json:"dependencies,omitempty"`
}

func IndexRepository(a report.Analysis) RepositoryIndex {
	x := RepositoryIndex{Files: a.Artifact.Files, Declarations: []Declaration{}}
	if a.Repository == nil {
		return x
	}

	nodes := map[string]report.Component{}
	links := map[string][]string{}
	invokes := map[string][]string{}
	calls := map[string][]string{}

	keys := map[string]string{}
	for _, e := range a.Repository.Entries {
		keys[e.ID] = e.Key
	}

	for _, n := range a.Components.Components {
		nodes[n.ID] = n
	}

	for _, edge := range a.Components.Edges {
		if edge.Relation == report.RelationDependsOn {
			calls[edge.From] = append(calls[edge.From], keys[edge.To])
			continue
		}

		if n := nodes[edge.To]; n.Path != "" && n.Path != nodes[edge.From].Path {
			links[edge.From] = append(links[edge.From], n.Path)
			if edge.ResolutionBase != "" {
				invokes[edge.From] = append(invokes[edge.From], key(n.Path, edge.ResolutionBase))
			}
		}
	}

	for _, e := range a.Repository.Entries {
		n := nodes[e.ID]
		d := Declaration{Key: e.Key, Fingerprint: e.Fingerprint, Path: n.Path, Kind: n.Kind, Event: e.Event, Condition: e.Condition, Host: n.Host, Dependencies: append(links[e.ID], e.Scopes...), Calls: calls[e.ID]}

		if n.Host == "local-script" {
			d.Context = key(n.Path, e.Root)
		}

		d.Invokes = invokes[e.ID]
		sort.Strings(d.Invokes)
		sort.Strings(d.Dependencies)
		x.Declarations = append(x.Declarations, d)
	}

	return x
}

type repoLookup struct {
	files    map[string]report.File
	entries  map[string][]Declaration
	incoming map[string][]string
	contexts map[string]string
}

func lookupRepository(index RepositoryIndex) repoLookup {
	x := repoLookup{map[string]report.File{}, map[string][]Declaration{}, map[string][]string{}, map[string]string{}}
	for _, f := range index.Files {
		x.files[f.Path] = f
	}

	for _, d := range index.Declarations {
		x.entries[d.Key] = append(x.entries[d.Key], d)
		// Calls refer to declaration keys, while Invokes uses script contexts.
		x.contexts["\x00"+d.Key] = d.Path

		if d.Context != "" {
			x.contexts["\x00"+d.Context] = d.Path
		}

		for _, call := range d.Invokes {
			x.incoming["\x00"+call] = append(x.incoming["\x00"+call], d.Key)
		}

		for _, call := range d.Calls {
			x.incoming["\x00"+call] = append(x.incoming["\x00"+call], d.Key)
		}

		for _, dep := range d.Dependencies {
			x.incoming[dep] = append(x.incoming[dep], d.Key)
		}
	}

	return x
}

func changedKeys[T any](a, b map[string]T, equal func(T, T) bool) []string {
	var keys []string

	for k, x := range a {
		if y, ok := b[k]; !ok || !equal(x, y) {
			keys = append(keys, k)
		}
	}

	for k := range b {
		if _, ok := a[k]; !ok {
			keys = append(keys, k)
		}
	}

	sort.Strings(keys)

	return keys
}

// RepositoryChanges walks the reverse dependency indexes of both versions.
// Each declaration is attributed to the first changed dependency in path order.
func RepositoryChanges(before, after RepositoryIndex) *report.RepositoryDelta {
	a, b := lookupRepository(before), lookupRepository(after)
	d := &report.RepositoryDelta{Version: report.RepositoryDeltaVersion}
	d.Files = changedKeys(a.files, b.files, func(x, y report.File) bool { return x == y })
	seen := map[string]bool{}
	add := func(dec Declaration, kind, target string) {
		seen[dec.Key] = true
		d.Changes = append(d.Changes, report.RepositoryChange{Declaration: dec.Path, Key: dec.Key, Kind: kind, Target: target})
	}

	keys := changedKeys(a.entries, b.entries, func(x, y []Declaration) bool { return digest(x) == digest(y) })
	for _, k := range keys {
		prev, next := a.entries[k], b.entries[k]
		if len(prev) == 1 && len(next) == 1 {
			kind := repoChangeKind(prev[0], next[0])

			add(next[0], kind, "")

			continue
		}

		for _, item := range prev {
			add(item, changeRemoved, "")
		}

		for _, item := range next {
			add(item, changeAdded, "")
		}
	}

	modeChanges(d, a, b)

	queue := append([]string(nil), d.Files...)
	for _, k := range keys {
		queue = append(queue, "\x00"+k)
	}

	propagateDependencies(queue, a, b, seen, add)

	return d
}

func propagateDependencies(queue []string, a, b repoLookup, seen map[string]bool, add func(Declaration, string, string)) {
	visited := map[string]bool{}

	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]

		if visited[name] {
			continue
		}

		visited[name] = true
		for _, index := range []repoLookup{a, b} {
			for _, k := range index.incoming[name] {
				if seen[k] {
					continue
				}

				for _, entry := range index.entries[k] {
					target := name
					if path := index.contexts[name]; path != "" {
						target = path
					} else if name[0] == 0 {
						target = entry.Path
					}

					add(entry, "dependency_changed", target)
					next := entry.Path

					if entry.Context != "" {
						next = "\x00" + entry.Context
					}

					queue = append(queue, next, "\x00"+k)
				}
			}
		}
	}
}

func modeChanges(d *report.RepositoryDelta, a, b repoLookup) {
	for _, path := range d.Files {
		if old, next := a.files[path], b.files[path]; old.Path != "" && next.Path != "" && old.Executable != next.Executable {
			d.Changes = append(d.Changes, report.RepositoryChange{Declaration: path, Kind: "executable_changed", Key: digest(path)})
		}
	}
}

func repoChangeKind(a, b Declaration) string {
	switch {
	case a.Condition != b.Condition:
		return "condition_changed"
	case a.Kind == "permissions":
		return "permissions_changed"
	case digest(a.Dependencies) != digest(b.Dependencies) || digest(a.Calls) != digest(b.Calls):
		return "target_changed"
	case a.Kind == "workflow" && a.Event == "events":
		return "events_changed"
	case a.Kind == "workflow" && a.Event == "defaults":
		return "defaults_changed"
	case a.Kind == "workflow" && a.Event == "env":
		return "env_changed"
	case a.Kind == "step":
		return "step_changed"
	default:
		return "declaration_changed"
	}
}

func (b *builder) repository() {
	if b.stopped || b.ctx.Err() != nil || b.before.Repository == nil && b.after.Repository == nil {
		return
	}

	delta := RepositoryChanges(IndexRepository(b.before), IndexRepository(b.after))
	b.delta.AlgorithmVersion = delta.Version

	changes := delta.Changes
	delta.Changes = nil

	files := delta.Files
	delta.Files = nil

	for _, file := range files {
		// A repository path projects the same root change, including omissions.
		keep, counted := b.rootChanges[file]
		if keep || !counted && b.retain() {
			delta.Files = append(delta.Files, file)
		}
	}

	for _, c := range changes {
		if b.retain() {
			delta.Changes = append(delta.Changes, c)
		}
	}

	b.delta.Repository = delta
}
