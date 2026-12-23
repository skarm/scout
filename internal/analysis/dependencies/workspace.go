package dependencies

import (
	"path"
	"strings"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/textmatch"
	"github.com/skarm/scout/report"
)

// Root workspaces can be an array or a packages object. Unsupported glob
// syntax is inconclusive, since exclusions can change the final membership.
func workspaceMember(root *jsonconfig.Node, rel string) bool {
	if rel == "" || rel == ".." || strings.Contains("/"+rel+"/", "/node_modules/") || rel == "." || path.IsAbs(rel) || path.Clean(rel) != rel || strings.HasPrefix(rel, "../") || strings.Contains(rel, "\\") || strings.Count(rel, "/") >= maxNPMLockDepth {
		return false
	}

	patterns := root.Get("workspaces")
	if patterns != nil && patterns.Kind == jsonconfig.KindObject {
		patterns = patterns.Get("packages")
	}

	if patterns == nil || patterns.Kind != jsonconfig.KindArray || len(patterns.Elements) > 256 {
		return false
	}

	matched := false

	for _, item := range patterns.Elements {
		raw, ok := item.Text()
		if !ok || len(raw) > 1024 {
			return false
		}

		exclude := strings.HasPrefix(raw, "!")

		glob := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(raw, "!"), "./"), "/")
		if strings.ContainsAny(glob, "[]()|") || !textmatch.SimpleGlob(glob) {
			return false
		}

		if textmatch.MatchGlob(glob, rel) {
			if exclude {
				return false
			}

			matched = true
		}
	}

	return matched
}

// Compare project identity only where a lock records the values. A missing
// manifest cannot confirm that a named lock belongs to a workspace.
func identityConflict(a, b *jsonconfig.Node) bool {
	for _, key := range []string{"name", "version"} {
		x, y := a.Get(key), b.Get(key)
		if x == nil || y == nil {
			continue
		}

		if x.Kind != jsonconfig.KindString || y.Kind != jsonconfig.KindString || x.String != y.String {
			return true
		}
	}

	return false
}

func (idx *lockIndex) belongs(manifest *jsonconfig.Node, rel string) string {
	root := idx.packages[""]
	if !idx.supported || root == nil || root.Kind != jsonconfig.KindObject {
		return "unverified"
	}

	if identityConflict(idx.envelope, root) || identityConflict(idx.manifest, root) || identityConflict(idx.manifest, idx.envelope) {
		return "conflict"
	}

	if rel != "" {
		if !workspaceMember(idx.manifest, rel) || !workspaceMember(root, rel) {
			return "unverified"
		}

		if idx.packages[rel] == nil {
			return "missing"
		}
	}

	if identityConflict(manifest, idx.packages[rel]) {
		return "conflict"
	}

	return ""
}

func linkedWorkspace(root, link *jsonconfig.Node) string {
	if v := link.Get("link"); v == nil || v.Kind != jsonconfig.KindBool || !v.Bool {
		return ""
	}

	target, ok := link.Get("resolved").Text()
	if !ok || !workspaceMember(root, target) {
		return ""
	}

	return target
}

func validWorkspaceLink(packages, link *jsonconfig.Node, slot string) bool {
	if link.Get("version") != nil {
		return false
	}

	rel := linkedWorkspace(packages.Get(""), link)
	if rel == "" {
		return false
	}

	target := packages.Get(rel)
	name, ok := target.Get("name").Text()

	return ok && name != "" && slot == "node_modules/"+name && !identityConflict(link, target)
}

func (idx *lockIndex) workspaceIdentity(lock, rel string) string {
	file, present := idx.sources[path.Join(path.Dir(lock), rel, "package.json")]
	if !present {
		return ""
	}

	_, manifest, _ := manifestTree(file, language.JSON)
	if manifest == nil || manifest.Kind != jsonconfig.KindObject || manifest.Get("name") == nil || manifest.Get("version") == nil {
		return "unverified"
	}

	if identityConflict(manifest, idx.packages[rel]) {
		return "conflict"
	}

	return ""
}

func (idx *lockIndex) localCandidate(d *report.Dependency, spec string, link *jsonconfig.Node) {
	d.LockStatus = "unverified"

	rel := linkedWorkspace(idx.packages[""], link)
	if rel == "" || !workspaceMember(idx.manifest, rel) {
		return
	}

	target := idx.packages[rel]
	name, _ := target.Get("name").Text()

	version, _ := target.Get("version").Text()
	if name != d.Module || !exactNPM(version) {
		return
	}

	if state := idx.workspaceIdentity(d.LockFile, rel); state != "" {
		d.LockStatus = state
		return
	}

	if matches, ok := npmRange(strings.TrimPrefix(spec, "workspace:"), version); ok {
		if !matches {
			d.LockStatus = "conflict"
			return
		}

		d.LockStatus = "candidate"
		d.LockVersion = version
	}
}
