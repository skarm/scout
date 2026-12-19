package dependencies

import (
	"context"
	"strings"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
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

	direct := map[string]bool{}
	partial := false

	for _, m := range packages.Members {
		if ctx.Err() != nil {
			return direct, false, true
		}

		if strings.Contains("/"+m.Key, "/node_modules/") {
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

		if installed[slot] {
			return slot, true
		}

		if dir == "" {
			return "", true
		}

		dir = dir[:max(0, strings.LastIndexByte(dir, '/'))]
	}
}
