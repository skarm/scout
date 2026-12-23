package dependencies

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"path"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/report"
)

type lockIndex struct {
	sources            map[string]document.File
	envelope, manifest *jsonconfig.Node
	supported          bool
	ownership          map[string]string
	specs              map[string]map[[2]string]string
	packages           map[string]*jsonconfig.Node
	installed          map[string]bool
	entries            map[int]*report.Dependency
}

func reconcileNPM(ctx context.Context, docs []document.File, out *report.DependencyReport) {
	sources := map[string]document.File{}
	entries := map[string]map[int]*report.Dependency{}

	for i := range out.Declarations {
		d := &out.Declarations[i]
		if d.Ecosystem != report.EcosystemNPM {
			continue
		}

		if entries[d.Source.Path] == nil {
			entries[d.Source.Path] = map[int]*report.Dependency{}
		}

		entries[d.Source.Path][d.Source.ByteStart] = d
	}

	if len(entries) == 0 {
		return
	}

	for _, d := range docs {
		sources[d.Artifact().Metadata().Path] = d
	}

	yarn := map[string]yarnVersions{}
	locks := indexLocks(ctx, docs, sources, entries)
	specs := map[string]map[[2]string]string{}

	for i := range out.Declarations {
		d := &out.Declarations[i]
		if strings.HasPrefix(d.Source.Path, report.ObjectPathPrefix) || d.Ecosystem != report.EcosystemNPM || path.Base(d.Source.Path) != "package.json" {
			continue
		}

		if ctx.Err() != nil {
			return
		}

		if specs[d.Source.Path] == nil {
			_, root, _ := manifestTree(sources[d.Source.Path], language.JSON)
			specs[d.Source.Path] = indexSpecs(root)
		}

		spec := specs[d.Source.Path][[2]string{d.Section, d.Module}]
		_, d.RangeParsed = npmRange(npmSelector(spec), "0.0.0")

		_, manifest, _ := manifestTree(sources[d.Source.Path], language.JSON)
		if affectsModule(manifest.Get("overrides"), d.Module) || affectsModule(manifest.Get("resolutions"), d.Module) {
			d.LockStatus = "unverified"
			continue
		}

		linkDeclaration(d, spec, locks, manifest, sources)

		if d.RangeParsed && d.LockStatus == "" {
			alternateLock(d, spec, sources, yarn)
		}
	}
}

func indexLocks(ctx context.Context, docs []document.File, sources map[string]document.File, entries map[string]map[int]*report.Dependency) map[string]*lockIndex {
	locks := map[string]*lockIndex{}
	cache := make(map[string]string)

	for _, d := range docs {
		if ctx.Err() != nil {
			return nil
		}

		name := d.Artifact().Metadata().Path
		if path.Base(name) != "package-lock.json" && path.Base(name) != "npm-shrinkwrap.json" {
			continue
		}

		unit, root, status := manifestTree(d, language.JSON)
		locks[name] = &lockIndex{}

		if status != report.UnitParsedLimited || root == nil {
			continue
		}

		idx := &lockIndex{specs: map[string]map[[2]string]string{}, packages: map[string]*jsonconfig.Node{}, installed: map[string]bool{}, entries: map[int]*report.Dependency{}}
		locks[name] = idx
		idx.envelope = root
		idx.sources = sources

		idx.ownership = map[string]string{}
		if manifest, ok := sources[path.Join(path.Dir(name), "package.json")]; ok {
			_, idx.manifest, _ = manifestTree(manifest, language.JSON)
		}

		if lv := root.Get("lockfileVersion"); lv != nil && lv.Kind == jsonconfig.KindNumber {
			version := unit.View.Text()[lv.Span.Start:lv.Span.End]
			idx.supported = version == "2" || version == "3"
		}

		pkgs := root.Get("packages")
		if pkgs == nil {
			continue
		}

		for _, m := range pkgs.Members {
			if ctx.Err() != nil {
				return nil
			}

			idx.packages[m.Key] = m.Value

			idx.installed[m.Key] = true

			span, err := unit.View.Original(m.Value.Span)
			if err != nil {
				continue
			}

			if dep := entries[name][span.Start]; dep != nil {
				idx.entries[m.Value.Span.Start] = dep

				dep.IntegrityStatus = integrity(name, m.Value, sources, cache)
			}
		}
	}

	return locks
}

func indexSpecs(root *jsonconfig.Node) map[[2]string]string {
	out := map[[2]string]string{}

	for _, field := range npmSections() {
		if deps := root.Get(field); deps != nil {
			for _, m := range deps.Members {
				if spec, ok := m.Value.Text(); ok {
					out[[2]string{field, m.Key}] = spec
				}
			}
		}
	}

	return out
}

func linkDeclaration(d *report.Dependency, spec string, locks map[string]*lockIndex, manifest *jsonconfig.Node, sources map[string]document.File) {
	dir := path.Dir(d.Source.Path)
	rel := ""

	for depth := 0; depth < maxNPMLockDepth; depth++ {
		for _, file := range []string{"npm-shrinkwrap.json", "package-lock.json"} {
			idx := locks[path.Join(dir, file)]
			if idx == nil {
				continue
			}

			d.LockFile = path.Join(dir, file)
			if idx.ownership == nil {
				d.LockStatus = "unverified"
				return
			}

			state, found := idx.ownership[rel]
			if !found {
				state = idx.belongs(manifest, rel)
				idx.ownership[rel] = state
			}

			if state != "" {
				d.LockStatus = state
				return
			}

			if rel != "" && (affectsModule(idx.manifest.Get("overrides"), d.Module) || affectsModule(idx.manifest.Get("resolutions"), d.Module)) {
				d.LockStatus = "unverified"
				return
			}

			idx.link(d, spec, rel)

			return
		}

		for _, alt := range []string{"yarn.lock", "pnpm-lock.yaml"} {
			if _, present := sources[path.Join(dir, alt)]; present {
				return
			}
		}

		if dir == "." || path.Dir(dir) == dir {
			return
		}

		rel = path.Join(path.Base(dir), rel)
		dir = path.Dir(dir)
	}
}

// Only link ranges whose membership can be established without a registry.
func compatible(spec string, entry *report.Dependency, name string, d *report.Dependency) bool {
	d.LockStatus = "unverified"

	if strings.HasPrefix(spec, "workspace:") {
		return false
	}

	if strings.HasPrefix(spec, "npm:") {
		s := strings.TrimPrefix(spec, "npm:")

		at := strings.LastIndexByte(s, '@')
		if at <= 0 {
			return false
		}

		name, spec = s[:at], s[at+1:]
	}

	if entry.Module != name {
		return false
	}

	v := entry.DeclaredVersion
	if spec == v {
		return true
	}

	match, ok := npmRange(spec, v)
	if ok {
		d.LockStatus = "conflict"
	}

	return ok && match
}

// A registry URL alone cannot attest captured bytes. Only explicit local
// tarball references inside the snapshot can be compared with an SRI digest.
func integrity(name string, n *jsonconfig.Node, files map[string]document.File, cache map[string]string) string {
	sri, ok := n.Get("integrity").Text()
	if !ok {
		return ""
	}

	ref, _ := n.Get("resolved").Text()

	rel, local := strings.CutPrefix(ref, "file:")
	if !local || path.IsAbs(rel) || strings.ContainsAny(rel, "\\%?#:") || strings.HasPrefix(name, report.ObjectPathPrefix) {
		return "declared"
	}

	target := path.Join(path.Dir(name), rel)

	f, ok := files[target]
	if !ok || strings.HasPrefix(target, "../") || f.Artifact().Metadata().Status != report.CaptureCaptured {
		return "declared"
	}

	alg, value, _ := strings.Cut(sri, "-")
	if strings.ContainsAny(value, " \t\r\n") {
		return "unsupported"
	}

	if alg != "sha512" && alg != "sha384" && alg != "sha256" {
		return "unsupported"
	}

	key := alg + ":" + target

	sum, found := cache[key]
	if !found {
		sum = encodedHash(alg, f.Artifact().Content())
		cache[key] = sum
	}

	if sum != value {
		return "mismatch"
	}

	return "verified"
}

func encodedHash(alg, content string) string {
	data := []byte(content)

	var hash []byte

	switch alg {
	case "sha512":
		h := sha512.Sum512(data)
		hash = h[:]
	case "sha384":
		h := sha512.Sum384(data)
		hash = h[:]
	case "sha256":
		h := sha256.Sum256(data)
		hash = h[:]
	default:
		return "unsupported"
	}

	return base64.StdEncoding.EncodeToString(hash)
}

func (idx *lockIndex) link(d *report.Dependency, spec, rel string) {
	if rel != "" && idx.packages[rel] == nil {
		return
	}

	if idx.specs[rel] == nil {
		idx.specs[rel] = indexSpecs(idx.packages[rel])
	}

	declared, ok := idx.specs[rel][[2]string{d.Section, d.Module}]
	if idx.packages[""] != nil && (!ok || declared != spec) {
		d.LockStatus = "conflict"
		return
	}

	slot, _ := npmSlot(rel, d.Module, idx.installed)
	if slot == "" {
		d.LockStatus = "missing"
		return
	}

	if idx.packages[slot].Get("link") != nil {
		idx.localCandidate(d, spec, idx.packages[slot])
		return
	}

	entry := idx.entries[idx.packages[slot].Span.Start]
	if entry == nil || entry.VersionSemantics != report.VersionExactLockfile {
		d.LockStatus = "unverified"
		return
	}

	if entry.IntegrityStatus == "mismatch" {
		d.LockStatus = "conflict"
		return
	}

	if !compatible(spec, entry, d.Module, d) {
		return
	}

	d.LockVersion = entry.DeclaredVersion
	d.LockedID = entry.ID
	d.LockStatus = "matched"
}

func affectsModule(n *jsonconfig.Node, name string) bool {
	if n == nil {
		return false
	}

	for _, m := range n.Members {
		if m.Key == name || strings.HasPrefix(m.Key, name+"@") || strings.HasSuffix(m.Key, "/"+name) || strings.ContainsAny(m.Key, "*?[") {
			return true
		}
	}

	return false
}
