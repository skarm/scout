package dependencies

import (
	"context"
	"path"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/report"
)

type evidenceKey struct {
	manifest document.Address
	module   string
}
type packageIndex struct {
	slots     map[string]map[string]bool
	docs      map[document.Address]document.File
	bom       map[evidenceKey][]report.PackageEvidence
	a         *report.Assessment
	remaining int
}

func PackageEvidence(ctx context.Context, docs []document.File, addresses map[string]document.Address, r *report.Analysis) {
	x := packageIndex{slots: map[string]map[string]bool{}, docs: map[document.Address]document.File{}, bom: map[evidenceKey][]report.PackageEvidence{}, a: r.Coverage.Assessment, remaining: maxDeclarations}

	ambiguous := x.indexDocuments(docs, addresses)
	for _, d := range docs {
		if ctx.Err() != nil {
			return
		}

		addr, ok := addresses[d.Artifact().Metadata().Path]
		if ok && !ambiguous[addr] && path.Ext(addr.Name) == ".json" && addr.Namespace != "" {
			x.cyclone(addr, d)
		}
	}

	specs := map[document.Address]map[[2]string]string{}

	for _, dep := range r.Dependencies.Declarations {
		if ctx.Err() != nil {
			return
		}

		addr, ok := addresses[dep.Source.Path]
		if !ok || ambiguous[addr] || dep.Ecosystem != report.EcosystemNPM || path.Base(addr.Name) != "package.json" {
			continue
		}

		if specs[addr] == nil {
			_, root, _ := manifestTree(x.docs[addr], language.JSON)
			specs[addr] = indexSpecs(root)
		}

		spec := specs[addr][[2]string{dep.Section, dep.Module}]
		if spec == "" || strings.HasPrefix(spec, "npm:") || !dep.RangeParsed {
			continue
		}

		x.observe(addr, dep, spec)
	}
}

func (x *packageIndex) cyclone(addr document.Address, d document.File) {
	u, root, _ := manifestTree(d, language.JSON)
	if v, _ := root.Get("bomFormat").Text(); v != "CycloneDX" {
		return
	}

	addr.Name = path.Join(path.Dir(addr.Name), "package.json")

	pkg, ok := x.docs[addr]
	if !ok {
		return
	}

	_, manifest, _ := manifestTree(pkg, language.JSON)
	owner := root.Get("metadata").Get("component")

	list := root.Get("components")
	if list == nil || owner == nil {
		return
	}

	for _, field := range []string{"name", "version"} {
		a, _ := manifest.Get(field).Text()

		b, _ := owner.Get(field).Text()
		if group, _ := owner.Get("group").Text(); field == "name" && group != "" {
			b = group + "/" + b
		}

		if a == "" || a != b {
			return
		}
	}

	for _, c := range list.Elements {
		if x.remaining <= 0 {
			x.a.Missing(report.AnalysisGap{Area: "resolution", Reason: "sbom_limit", Path: d.Artifact().Metadata().Path, Review: true})
			return
		}

		x.remaining--
		name, _ := c.Get("name").Text()

		group, _ := c.Get("group").Text()
		if group != "" {
			name = group + "/" + name
		}

		v, _ := c.Get("version").Text()

		purl, _ := c.Get("purl").Text()
		if len(v) > maxDependencyVersionBytes || !exactNPM(v) || strings.ReplaceAll(purl, "%40", "@") != "pkg:npm/"+name+"@"+v {
			continue
		}

		ref, ok := declarationSource(d, &u, c.Span)
		if ok {
			key := evidenceKey{addr, name}
			x.bom[key] = append(x.bom[key], report.PackageEvidence{Origin: "cyclonedx_candidate", Source: ref, Version: v})
		}
	}
}

func (x *packageIndex) observe(addr document.Address, d report.Dependency, spec string) {
	candidates := x.bom[evidenceKey{addr, d.Module}]
	if !strings.Contains(d.Module, "..") && !strings.HasPrefix(d.Module, "/") {
		dir := path.Dir(addr.Name)
		if dir == "." {
			dir = ""
		}

		slot, _ := npmSlot(dir, d.Module, x.slots[addr.Namespace])

		pkg := document.Address{Namespace: addr.Namespace, Name: slot + "/package.json"}
		if doc, ok := x.docs[pkg]; ok && slot != "" {
			u, root, _ := manifestTree(doc, language.JSON)
			name, _ := root.Get("name").Text()

			v := root.Get("version")
			if name == d.Module && v != nil && len(v.String) <= maxDependencyVersionBytes && exactNPM(v.String) {
				if ref, ok := declarationSource(doc, &u, v.Span); ok {
					candidates = append(candidates, report.PackageEvidence{Source: ref, Origin: "installed_manifest", Version: v.String})
				}
			}
		}
	}

	for _, c := range candidates {
		if len(x.a.PackageEvidence) >= maxDeclarations {
			x.a.Missing(report.AnalysisGap{Area: "resolution", Reason: "package_evidence_limit", Path: d.Source.Path, Review: true})
			return
		}

		match, known := npmRange(npmSelector(spec), c.Version)
		if !known {
			continue
		}

		c.DeclarationID = d.ID
		c.RangeMatch = match
		c.LockConflict = d.LockedID != "" && d.LockVersion != "" && d.LockVersion != c.Version

		x.a.PackageEvidence = append(x.a.PackageEvidence, c)
		if c.Origin == "installed_manifest" && (!match || c.LockConflict) {
			x.a.Missing(report.AnalysisGap{Area: "resolution", Reason: "installed_version_conflict", Check: report.EcosystemNPM, Path: c.Source.Path, Start: c.Source.ByteStart, End: c.Source.ByteEnd, Review: true})
		}
	}
}

func (x *packageIndex) indexDocuments(docs []document.File, addresses map[string]document.Address) map[document.Address]bool {
	ambiguous := map[document.Address]bool{}

	for _, d := range docs {
		m := d.Artifact().Metadata()
		if addr, ok := addresses[m.Path]; ok && m.Status == report.CaptureCaptured {
			if _, exists := x.docs[addr]; exists {
				ambiguous[addr] = true
			}

			x.docs[addr] = d
			if path.Base(addr.Name) == "package.json" {
				if x.slots[addr.Namespace] == nil {
					x.slots[addr.Namespace] = map[string]bool{}
				}

				x.slots[addr.Namespace][path.Dir(addr.Name)] = true
			}
		}
	}

	for addr := range ambiguous {
		delete(x.docs, addr)
	}

	return ambiguous
}
