package dependencies

import (
	"context"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/syntax/language"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/metadata"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/report"
)

type tomlCollector struct {
	ctx     context.Context
	doc     document.File
	out     *report.DependencyReport
	unit    document.Unit
	partial bool
}

// Collect only real TOML parser trees. References cover the enclosing unit
// because the selected decoder does not expose scalar positions. No includes are followed.
func collectPythonTOML(ctx context.Context, doc document.File, out *report.DependencyReport, name string) {
	u, root, status := manifestTree(doc, language.TOML)

	mi := len(out.Manifests)
	out.Manifests = append(out.Manifests, report.DependencyManifest{
		Path:          doc.Artifact().Metadata().Path,
		Status:        status,
		Parser:        u.ParserID,
		ParserVersion: u.ParserVersion,
	})

	if root == nil || root.Kind != jsonconfig.KindObject {
		return
	}

	c := tomlCollector{ctx: ctx, doc: doc, out: out, unit: u}

	switch name {
	case pyprojectName:
		c.pyproject(root)
	case pipfileName:
		c.pipfile(root)
	case uvLockName, poetryLockName:
		c.lock(root, name)
	}

	if c.partial {
		out.Manifests[mi].Status = report.OutcomePartial
	}

	if ctx.Err() != nil {
		out.Manifests[mi].Status = report.OutcomeCancelled
	}
}

func (c *tomlCollector) add(pkg, version, kind string, n *jsonconfig.Node, info declaration) {
	if c.ctx.Err() != nil || n == nil || !appendDecl(c.out, c.doc, &c.unit, report.EcosystemPyPI, pkg, version, kind, n.Span, info) {
		c.partial = true
	}
}

func (c *tomlCollector) requirement(n *jsonconfig.Node, sources pyprojectSources, info declaration) {
	s, ok := n.Text()
	if !ok {
		c.partial = true
		return
	}

	s = strings.TrimSpace(s)

	m := requirement.FindStringSubmatch(s)
	if m == nil || !pythonDependencyName(m[1]) {
		c.partial = true
		return
	}

	kind := report.VersionUnresolved
	if m[2] == "==" && exactPyVersion.MatchString(m[3]) && len(m[0]) == len(s) && sources.permits(m[1]) {
		kind = report.VersionExactDeclaration
	} else {
		c.partial = true
	}

	info.spec = requirementSpec(s, m[1])
	c.add(m[1], m[3], kind, n, info)
}

func (c *tomlCollector) list(n *jsonconfig.Node, sources pyprojectSources, info declaration) {
	c.requirementsList(n, func(item *jsonconfig.Node) { c.requirement(item, sources, info) })
}

func (c *tomlCollector) requirementsList(n *jsonconfig.Node, visit func(*jsonconfig.Node)) {
	if n == nil {
		return
	}

	if n.Kind != jsonconfig.KindArray {
		c.partial = true
		return
	}

	for _, item := range n.Elements {
		visit(item)
	}
}

func (c *tomlCollector) groupedLists(n *jsonconfig.Node, sources pyprojectSources, info declaration) {
	if !c.table(n) {
		return
	}

	for _, member := range n.Members {
		info.group = member.Key
		c.list(member.Value, sources, info)
	}
}

func (c *tomlCollector) table(n *jsonconfig.Node) bool {
	if n == nil {
		return false
	}

	if n.Kind != jsonconfig.KindObject {
		c.partial = true
		return false
	}

	return true
}

func (c *tomlCollector) pyproject(root *jsonconfig.Node) {
	tool := root.Get("tool")
	poetry, pdm, hatch, uv := tool.Get("poetry"), tool.Get("pdm"), tool.Get("hatch"), tool.Get("uv")
	poetryTables := c.poetryTables(poetry)
	sources := pyprojectSourcePolicy(c.ctx, root, poetryTables)
	buildSources := sources.restrict(emptyOptionLists(uv, "build-constraint-dependencies"))
	buildSources.poetryOverrides = poetryOrigins{}
	sources = sources.restrict(emptyOptionLists(uv, "override-dependencies", "constraint-dependencies", "exclude-dependencies"))
	pdmSources := sources.restrict(pdmPublicSources(pdm))
	hatchSources := sources.restrict(hatchPublicSources(c.ctx, hatch, uv))
	standardSources := pdmSources.restrict(hatchSources.valid)
	project := root.Get("project")

	c.list(project.Get("dependencies"), standardSources, declaration{section: "project.dependencies"})
	c.groupedLists(project.Get("optional-dependencies"), standardSources, declaration{section: "project.optional-dependencies"})
	c.groupedLists(root.Get("dependency-groups"), standardSources, declaration{section: "root.dependency-groups"})
	c.list(root.Get("build-system").Get("requires"), buildSources, declaration{section: "build-system.requires"})

	for _, table := range poetryTables {
		c.poetryDependencies(table, sources)
	}

	if c.table(pdm) {
		c.pdmGroups(pdm.Get("dev-dependencies"), pdmSources)
	}

	if c.table(hatch) {
		c.hatchEnvironments(hatch.Get("envs"), hatchSources)
	}

	if c.table(uv) {
		c.list(uv.Get("dev-dependencies"), sources, declaration{section: "uv.dev-dependencies"})
	}
}

type poetryDependencyTable struct {
	group string
	deps  *jsonconfig.Node
}

func (c *tomlCollector) poetryTables(poetry *jsonconfig.Node) []poetryDependencyTable {
	if !c.table(poetry) {
		return nil
	}

	tables := []poetryDependencyTable{{group: "main", deps: poetry.Get("dependencies")}, {group: "dev", deps: poetry.Get("dev-dependencies")}}
	if groups := poetry.Get("group"); c.table(groups) {
		for _, group := range groups.Members {
			if c.table(group.Value) {
				tables = append(tables, poetryDependencyTable{group: normalizePyPIName(group.Key), deps: group.Value.Get("dependencies")})
			}
		}
	}

	return tables
}

func (c *tomlCollector) poetryDependencies(table poetryDependencyTable, sources pyprojectSources) {
	if !c.table(table.deps) {
		return
	}

	for _, member := range table.deps.Members {
		if strings.EqualFold(member.Key, "python") {
			continue
		}

		if !pythonDependencyName(member.Key) {
			c.partial = true
			continue
		}

		sourceName, _ := member.Value.Get("source").Text()
		publicIndex := sources.poetryIndexes[strings.ToLower(sourceName)]
		version := strings.TrimSpace(poetryVersion(member.Value, publicIndex))
		version = strings.TrimSpace(strings.TrimPrefix(version, "=="))
		kind := report.VersionUnresolved

		if exactPyVersion.MatchString(version) && sources.permitsPoetry(table.group, member.Key, publicIndex) {
			kind = report.VersionExactDeclaration
		} else {
			c.partial = true
		}

		c.add(member.Key, version, kind, member.Value, declaration{section: "poetry.dependencies", group: table.group, spec: pythonDependencySpec(member.Value, version)})
	}
}

// Structured declarations can change their source or conditions without
// changing the version eligible for advisory lookup. Keep source URLs private.
func pythonDependencySpec(n *jsonconfig.Node, version string) string {
	if n.Kind == jsonconfig.KindString {
		return version
	}

	return "structured\x00" + metadata.CanonicalHash(n)
}

func poetryVersion(n *jsonconfig.Node, publicIndex bool) string {
	if version, ok := n.Text(); ok {
		return version
	}

	// Other keys can specify a direct source or make the version conditional.
	for _, member := range n.Members {
		switch member.Key {
		case "version":
		case "source":
			if !publicIndex {
				return ""
			}
		case "optional", "allow-prereleases":
			if member.Value.Kind != jsonconfig.KindBool {
				return ""
			}
		case "extras":
			if !isStringList(member.Value) {
				return ""
			}
		default:
			return ""
		}
	}

	version, _ := n.Get("version").Text()

	return version
}

func (c *tomlCollector) hatchEnvironments(n *jsonconfig.Node, sources pyprojectSources) {
	if !c.table(n) {
		return
	}

	for _, env := range n.Members {
		if !c.table(env.Value) {
			continue
		}

		c.list(env.Value.Get("dependencies"), sources, declaration{section: "hatch.dependencies", group: env.Key})
		c.list(env.Value.Get("extra-dependencies"), sources, declaration{section: "hatch.extra-dependencies", group: env.Key})

		valid := visitHatchOverrides(env.Value.Get("overrides"), func(option jsonconfig.Member) {
			switch strings.TrimPrefix(option.Key, "set-") {
			case "dependencies", "extra-dependencies":
				c.requirementsList(option.Value, func(item *jsonconfig.Node) {
					if item.Kind == jsonconfig.KindObject {
						item = item.Get("value")
					}

					c.requirement(item, sources.restrict(false), declaration{section: "hatch.overrides", group: env.Key + "." + option.Key})
				})
			}
		})
		c.partial = c.partial || !valid
	}
}

func (c *tomlCollector) pipfile(root *jsonconfig.Node) {
	indexes := pipfileSources(root.Get("source"))
	c.partial = c.partial || !indexes.valid

	for _, group := range root.Members {
		if slices.Contains([]string{"source", "requires", "scripts", "pipenv"}, group.Key) {
			continue
		}

		table := group.Value

		if table.Kind != jsonconfig.KindObject {
			c.partial = true
			continue
		}

		for _, member := range table.Members {
			version, ok := member.Value.Text()
			if !ok {
				version, _ = member.Value.Get("version").Text()
			}

			kind := report.VersionUnresolved
			if pipfileExactVersion(member.Value, version, indexes) {
				kind, version = report.VersionExactDeclaration, strings.TrimPrefix(version, "==")
			} else {
				c.partial = true
			}

			c.add(member.Key, version, kind, member.Value, declaration{section: "pipfile", group: group.Key, spec: pythonDependencySpec(member.Value, version)})
		}
	}
}

func (c *tomlCollector) lock(root *jsonconfig.Node, name string) {
	packages := root.Get("package")
	if packages == nil || packages.Kind != jsonconfig.KindArray {
		c.partial = true
		return
	}

	for _, pkg := range packages.Elements {
		pn, ok := pkg.Get("name").Text()
		version, versionOK := pkg.Get("version").Text()

		if !ok {
			c.partial = true
			continue
		}

		kind := report.VersionUnresolved

		source := pkg.Get("source")
		if versionOK && pythonRegistrySource(source, name) && exactPyVersion.MatchString(version) {
			kind = report.VersionExactLockfile
		} else {
			c.partial = true
		}

		spec := version
		if source != nil {
			spec += "\x00" + metadata.CanonicalHash(source)
		}

		c.add(pn, version, kind, pkg, declaration{section: "package", spec: spec, indirect: true})
	}
}

// PythonLockRegistry returns an explicit registry only when no other
// selector in the same source table competes with it.
func PythonLockRegistry(source *jsonconfig.Node) (string, bool) {
	for _, key := range []string{"url", "git", "path", "directory", "editable", "virtual"} {
		if source.Get(key) != nil {
			return "", false
		}
	}

	return source.Get("registry").Text()
}

func pythonRegistrySource(source *jsonconfig.Node, name string) bool {
	if name == uvLockName {
		address, ok := PythonLockRegistry(source)

		return ok && publicPythonRegistry(address)
	}

	if source == nil {
		return true
	}

	kind, _ := source.Get("type").Text()
	address, _ := source.Get("url").Text()

	return source.Get("registry") == nil && (kind == "legacy" || kind == "index") && publicPythonRegistry(address)
}
