package dependencies

import (
	"context"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/report"
)

func npmSections() []string {
	return []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}
}

// npm records root and workspace manifests outside node_modules. Resolve each
// declared name to its nearest installed slot, including hoisted packages.
// The slot name, not the package's optional alias target, controls resolution.
func npmDirectPackages(ctx context.Context, packages *jsonconfig.Node) (map[string]bool, bool, bool) {
	installed := make(map[string]bool, len(packages.Members))
	for _, m := range packages.Members {
		installed[m.Key] = true
	}

	root := packages.Get("")
	direct := map[string]bool{}
	partial := false

	for _, m := range packages.Members {
		if ctx.Err() != nil {
			return direct, false, true
		}

		if strings.Contains("/"+m.Key, "/node_modules/") {
			continue
		}

		if m.Key != "" && !workspaceMember(root, m.Key) {
			partial = true
			continue
		}

		if !markNPMDirect(m.Key, m.Value, installed, direct) {
			partial = true
		}
	}

	return direct, installed[""] && !partial, partial
}

func markNPMDirect(dir string, manifest *jsonconfig.Node, installed, direct map[string]bool) bool {
	if manifest.Kind != jsonconfig.KindObject {
		return false
	}

	valid := true

	for _, field := range npmSections() {
		deps := manifest.Get(field)
		if deps == nil {
			continue
		}

		if deps.Kind != jsonconfig.KindObject {
			valid = false
			continue
		}

		for _, dep := range deps.Members {
			slot, ok := npmSlot(dir, dep.Key, installed)
			if _, text := dep.Value.Text(); !text || !ok {
				valid = false
				continue
			}

			if slot != "" {
				direct[slot] = true
			}
		}
	}

	return valid
}

func npmSlot(dir, name string, installed map[string]bool) (string, bool) {
	if strings.Count(dir, "/") >= maxNPMLockDepth || strings.Contains(name, "/") && (!strings.HasPrefix(name, "@") || strings.Count(name, "/") != 1) {
		return "", false
	}

	for {
		slot := "node_modules/" + name
		if dir != "" {
			slot = dir + "/" + slot
		}

		if dir != "node_modules" && !strings.HasSuffix(dir, "/node_modules") && installed[slot] {
			return slot, true
		}

		if dir == "" {
			return "", true
		}

		dir = dir[:max(0, strings.LastIndexByte(dir, '/'))]
	}
}

// linkNPMParents records one shortest declared path from a direct slot.
// It never resolves packages or infers execution. Missing links leave the
// existing directness and advisory lookup intact.
func linkNPMParents(ctx context.Context, packages *jsonconfig.Node, slots map[string]int, declarations []report.Dependency) {
	if len(slots) == 0 || len(packages.Members) > maxDeclarations+1 {
		return
	}

	nodes := make(map[string]*jsonconfig.Node, len(packages.Members))
	installed := make(map[string]bool, len(packages.Members))

	var level []string

	for _, m := range packages.Members {
		if installed[m.Key] {
			return
		}

		installed[m.Key] = true

		nodes[m.Key] = m.Value
		if i, ok := slots[m.Key]; ok && declarations[i].Directness == "direct" {
			level = append(level, m.Key)
		}
	}

	graph := npmGraph{nodes: nodes, slots: slots, installed: installed, declarations: declarations, budget: maxDeclarations * 4}

	for depth := 0; len(level) > 0 && depth < maxNPMLockDepth; depth++ {
		slices.Sort(level)

		var next []string
		for _, slot := range level {
			if !graph.visit(ctx, slot, &next) {
				return
			}
		}

		level = next
	}
}

type npmGraph struct {
	nodes        map[string]*jsonconfig.Node
	slots        map[string]int
	installed    map[string]bool
	declarations []report.Dependency
	budget       int
}

func (g *npmGraph) visit(ctx context.Context, slot string, next *[]string) bool {
	node := g.nodes[slot]
	if node.Get("link") != nil || len(slot) > maxDependencyNameBytes*maxNPMLockDepth {
		return true
	}

	for _, field := range []string{"dependencies", "optionalDependencies", "peerDependencies"} {
		deps := node.Get(field)
		if deps == nil || deps.Kind != jsonconfig.KindObject {
			continue
		}

		for _, dep := range deps.Members {
			if ctx.Err() != nil || g.budget == 0 {
				return false
			}

			g.budget--

			spec, ok := dep.Value.Text()
			if !ok || len(dep.Key) > maxDependencyNameBytes || dep.Key == "" {
				continue
			}

			if child := g.link(slot, dep.Key, spec); child != "" {
				*next = append(*next, child)
			}
		}
	}

	return true
}

func (g *npmGraph) link(slot, name, spec string) string {
	child, ok := npmSlot(slot, name, g.installed)
	if !ok || child == "" {
		return ""
	}

	i, found := g.slots[child]
	if !found || g.declarations[i].Directness != "indirect" || g.declarations[i].NPMParentID != "" {
		return ""
	}

	entry := &g.declarations[i]
	if entry.VersionSemantics != report.VersionExactLockfile || !compatible(spec, entry, name, &report.Dependency{}) {
		return ""
	}

	g.declarations[i].NPMParentID = g.declarations[g.slots[slot]].ID

	return child
}
