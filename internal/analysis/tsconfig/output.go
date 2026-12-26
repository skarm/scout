package tsconfig

import (
	"path"
	"strings"

	"github.com/skarm/scout/internal/textmatch"
	"github.com/skarm/scout/report"
)

func (x *Index) SourceCandidates(pkg location, value, key string, start, end int) {
	if x == nil || x.assessment == nil || x.files[pkg] == "" || path.IsAbs(value) || strings.ContainsAny(value, "*\\") {
		return
	}

	dir := path.Dir(pkg.Name)
	config := location{Namespace: pkg.Namespace, Name: path.Join(dir, "tsconfig.json")}

	v, ok := x.configs[config]
	if !ok || v.enabled("noEmit") || v.enabled("emitDeclarationOnly") {
		return
	}

	out := v.directory("outDir", dir)
	root := v.directory("rootDir", dir)

	if v.settings["outDir"] == nil {
		out = root
	}

	target := path.Join(dir, value)
	if !local(target) || !local(root) || !local(out) {
		return
	}

	if out != "." {
		if !strings.HasPrefix(target, out+"/") {
			return
		}

		target = strings.TrimPrefix(target, out+"/")
	}

	ext := path.Ext(target)

	var sources []string

	switch ext {
	case ".js":
		sources = []string{".ts", ".tsx"}
	case ".mjs":
		sources = []string{".mts"}
	case ".cjs":
		sources = []string{".cts"}
	default:
		return
	}

	if v.enabled("allowJs") {
		sources = append(sources, ext)
	}

	for _, suffix := range sources {
		file := path.Join(root, strings.TrimSuffix(target, ext)+suffix)

		if strings.HasSuffix(strings.TrimSuffix(file, suffix), ".d") && suffix != ".tsx" {
			continue
		}

		source := location{Namespace: pkg.Namespace, Name: file}

		name := x.files[source]
		if name == "" || !x.inProject(config, v, file) {
			continue
		}

		if len(x.assessment.SourceCandidates) >= 1024 {
			x.gap(config, x.roots[config], "source_candidate_limit")
			return
		}

		x.assessment.SourceCandidates = append(x.assessment.SourceCandidates, report.SourceCandidate{Project: x.projectInputs(config, pkg, source), Manifest: x.files[pkg], Config: x.files[config], Source: name, Field: key, Start: start, End: end})
	}
}
func (v options) enabled(k string) bool { return v.settings[k] != nil && v.settings[k].Bool }
func (v options) directory(k, fallback string) string {
	if name, ok := v.settings[k].Text(); ok {
		if path.IsAbs(name) {
			return ".."
		}

		return path.Join(path.Dir(v.origins[k].Name), name)
	}

	return fallback
}

func (x *Index) inProject(config location, v options, file string) bool {
	allowed := v.settings["include"] == nil && v.settings["files"] == nil
	for _, k := range []string{"files", "include", "exclude"} {
		list := v.settings[k]
		if list == nil {
			continue
		}

		origin := v.origins[k]
		dir := path.Dir(origin.Name)

		for _, item := range list.Elements {
			if !x.spendAt(config, origin, item) {
				return false
			}

			raw, ok := item.Text()
			if !ok || path.IsAbs(raw) {
				continue
			}

			if k == "files" {
				if file == path.Join(dir, raw) {
					return true
				}

				continue
			}

			pattern := projectGlob(dir, raw)
			if !textmatch.SimpleGlob(pattern) {
				x.gapAt(config, origin, item, "unsupported_project_pattern")
				return false
			}

			if textmatch.MatchGlob(pattern, file) {
				allowed = k == "include"
			}
		}
	}

	return allowed
}

func projectGlob(origin, raw string) string {
	// An explicit "." denotes a directory even when the config location
	// itself contains a dot, e.g. packages/app.v1.
	pattern := path.Join(origin, raw)
	if pattern == "." || path.Clean(raw) == "." || !strings.ContainsAny(pattern, "*?") && path.Ext(pattern) == "" {
		return path.Join(pattern, "**")
	}

	return pattern
}
