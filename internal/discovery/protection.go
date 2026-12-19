package discovery

import (
	"path/filepath"

	"github.com/skarm/scout/internal/capture/rootfs"
)

// Plan publication boundaries independently of traversal budgets. Only known
// configuration locations are protected, so ordinary reports in the selected
// home or project remain writable even when the inventory is incomplete.
func (b *builder) protectLocations() {
	homes := protectedHomes(b.options.Home)
	for _, agent := range b.agents {
		override := *agent.homeOverride(&b.options)
		for _, home := range homes {
			b.protectRelative(home, agent.user)

			if override == "" {
				b.protectRelative(home, agent.defaultHome)
			}
		}

		if override != "" {
			for _, home := range protectedHomes(override) {
				b.protectRelative(home, agent.relocated)
			}
		}

		if root := agent.systemRoot(); b.options.System && root != "" {
			b.protect(root)
		}
	}
}

// Keep the selected spelling and the actual location even if discovery
// stops before opening this home or the selected alias changes later.
func protectedHomes(base string) []string {
	if resolved, err := rootfs.Resolve(base); err == nil && resolved != base {
		return []string{base, resolved}
	}

	return []string{base}
}

func (b *builder) protectProjectAncestors(dir string) {
	// Do not depend on discovering .git or on successful source reads: an early
	// stop must still protect possible inputs in the bounded ancestor chain.
	for range maxDiscoveryAncestorDepth {
		for _, agent := range b.agents {
			b.protectRelative(dir, agent.project)
		}

		// prepareProjects also walks the fully resolved ancestor chain.
		// Cleaning an unresolved parent traversal would guard unrelated directories.
		if filepath.Clean(dir) != dir {
			return
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			return
		}

		dir = parent
	}
}

func (b *builder) protectRelative(base string, paths []location) {
	for _, item := range paths {
		relative := filepath.FromSlash(item.path)
		if filepath.Separator == '/' {
			// Join would collapse link/.. before the publication guard resolves it.
			b.protect(base + "/" + relative)
		} else {
			b.protect(filepath.Join(base, relative))
		}
	}
}

func (b *builder) protect(name string) {
	absolute, err := rootfs.AbsoluteTarget(name)
	if err != nil {
		b.issue(codeInvalidRoot, name)
		return
	}

	if b.protected == nil {
		b.protected = map[string]bool{}
	}

	if !b.protected[absolute] {
		b.protected[absolute] = true
		b.out.protectedInputs = append(b.out.protectedInputs, absolute)
	}
}
