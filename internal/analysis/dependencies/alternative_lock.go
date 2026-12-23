package dependencies

import (
	"path"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/report"
)

type yarnVersions map[string]string

func yarnIndex(text string) yarnVersions {
	out := yarnVersions{}
	if len(text) > 2<<20 {
		return out
	}

	var selectors []string

	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if !strings.HasPrefix(line, " ") {
			selectors = nil
			if strings.HasSuffix(line, ":") {
				selectors = strings.Split(strings.TrimSuffix(line, ":"), ", ")
			}

			continue
		}

		rest, ok := strings.CutPrefix(line, "  version ")
		if !ok {
			rest, ok = strings.CutPrefix(line, "  version: ")
		}

		if !ok {
			continue
		}

		v := strings.Trim(rest, "\"'")
		for _, key := range selectors {
			key = strings.Trim(key, "\"'")
			if _, duplicate := out[key]; duplicate || !exactNPM(v) {
				out[key] = ""
			} else {
				out[key] = v
			}
		}

		selectors = nil
	}

	return out
}

func alternateLock(d *report.Dependency, spec string, sources map[string]document.File, cache map[string]yarnVersions) {
	dir := path.Dir(d.Source.Path)
	rel := "."

	for depth := 0; depth < maxNPMLockDepth; depth++ {
		yarn, pnpm := path.Join(dir, "yarn.lock"), path.Join(dir, "pnpm-lock.yaml")
		y, yok := sources[yarn]

		p, pok := sources[pnpm]
		if yok || pok {
			d.LockStatus = "unverified"

			if yok && pok {
				return
			}

			var v string

			if yok {
				if !yarnMember(sources, dir, rel, d.Module) {
					return
				}

				v = yarnCandidate(cache, yarn, y, d.Module, spec)
				d.LockFile = yarn
			} else {
				_, root, _ := manifestTree(p, language.YAML)

				item := root.Get("importers").Get(rel).Get(d.Section).Get(d.Module)
				if s, _ := item.Get("specifier").Text(); s != spec {
					return
				}

				v, _ = item.Get("version").Text()
				v, _, _ = strings.Cut(v, "(")
				d.LockFile = pnpm
			}

			if !exactNPM(v) {
				return
			}

			if matches, ok := npmRange(npmSelector(spec), v); ok && matches {
				d.LockVersion = v
				d.LockStatus = "candidate"
			}

			return
		}

		if dir == "." || path.Dir(dir) == dir {
			return
		}

		rel = path.Join(path.Base(dir), rel)
		dir = path.Dir(dir)
	}
}

func yarnCandidate(cache map[string]yarnVersions, yarn string, y document.File, module, spec string) string {
	if cache[yarn] == nil {
		cache[yarn] = yarnIndex(y.Artifact().Content())
	}

	a, aok := cache[yarn][module+"@"+spec]

	b, bok := cache[yarn][module+"@npm:"+spec]
	if aok && bok && a != b {
		return ""
	}

	if aok {
		return a
	}

	return b
}

func yarnMember(sources map[string]document.File, dir, rel, name string) bool {
	if rel == "." {
		return true
	}

	owner, present := sources[path.Join(dir, "package.json")]
	if !present {
		return false
	}

	_, root, _ := manifestTree(owner, language.JSON)

	return workspaceMember(root, rel) && !affectsModule(root.Get("resolutions"), name)
}
