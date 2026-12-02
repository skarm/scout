package skillworkflow

import (
	"context"
	"path"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/artifactpath"
	"github.com/skarm/scout/report"
)

func localPath(arg string) (string, bool) {
	name := strings.TrimPrefix(arg, "./")
	return name, !strings.HasPrefix(arg, "-") && artifactpath.Validate(name, 512, 16) == nil
}

func entry(files []report.File, name string) (report.File, bool) {
	at, found := slices.BinarySearchFunc(files, name, func(file report.File, name string) int {
		return strings.Compare(file.Path, name)
	})
	if !found {
		return report.File{}, false
	}

	return files[at], true
}

func withinSkill(inventory report.Artifact, root, name string) bool {
	if !inventory.InventoryComplete {
		return false
	}

	files := inventory.Files
	if meta, found := entry(files, name); found && meta.Status != report.CaptureCaptured {
		return false
	}

	for dir := path.Dir(name); dir != root; dir = path.Dir(dir) {
		if dir == "." {
			return false
		}

		if _, exists := entry(files, dir); exists {
			return false
		}

		if _, exists := entry(files, path.Join(dir, "SKILL.md")); exists {
			return false
		}
	}

	return true
}

// pathSpellings models both files and directories in the captured namespace.
type pathSpellings struct {
	names            map[string]pathEntry
	emptyDirectories []string
	limited          bool
	work             int
}

type pathEntry struct {
	name      string
	directory bool
}

func (p *pathSpellings) checkOutput(ctx context.Context, inventory report.Artifact, root, name string) report.SkillWorkflowReason {
	if !withinSkill(inventory, root, name) {
		return report.WorkflowLink
	}

	if p.names == nil && !p.limited {
		p.build(ctx, inventory.Files)
	}

	if p.limited {
		return report.WorkflowLimit
	}

	parent := path.Dir(name)
	if p.has(name) || !p.exact(parent) || (parent != "." && !p.names[artifactpath.Fold(parent)].directory) {
		return report.WorkflowLink
	}

	return ""
}

func (p *pathSpellings) build(ctx context.Context, files []report.File) {
	if len(files)+len(p.emptyDirectories) > maxInventoryWork {
		p.limited = true
		return
	}

	p.names = make(map[string]pathEntry, len(files)+len(p.emptyDirectories))
	for _, file := range files {
		if !p.add(ctx, file.Path, false) {
			return
		}
	}

	for _, dir := range p.emptyDirectories {
		if !p.add(ctx, dir, true) {
			return
		}
	}
}

func (p *pathSpellings) add(ctx context.Context, name string, directory bool) bool {
	for ; name != "."; name, directory = path.Dir(name), true {
		p.work++
		if p.work > maxInventoryWork || p.work%64 == 0 && ctx.Err() != nil {
			p.limited = true
			return false
		}

		folded := artifactpath.Fold(name)

		next := pathEntry{name: name, directory: directory}
		if known, exists := p.names[folded]; exists {
			if known == next {
				break // Its ancestors have already been inspected.
			}

			next = pathEntry{} // Alternate spellings or incompatible types.
		}

		p.names[folded] = next
	}

	return true
}

func (p *pathSpellings) exact(name string) bool {
	for dir := name; dir != "."; dir = path.Dir(dir) {
		if known, exists := p.names[artifactpath.Fold(dir)]; exists && known.name != dir {
			return false
		}
	}

	return true
}

func (p *pathSpellings) has(name string) bool {
	_, exists := p.names[artifactpath.Fold(name)]

	return exists
}
