package dependencies

import (
	"context"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
)

type pyprojectSources struct {
	poetryOverrides     poetryOrigins
	indexes             map[string]bool
	poetryIndexes       map[string]bool
	packages            map[string]*jsonconfig.Node
	poetryDefaultPublic bool
	defaultPublic       bool
	valid               bool
}

func (p pyprojectSources) restrict(public bool) pyprojectSources {
	p.valid = p.valid && public

	return p
}

// Missing provenance retains declaration semantics. Captured source overrides
// must not turn a private fork into a public PyPI advisory coordinate. This is
// deliberately not a resolver: conditional, ambiguous and non-index sources
// remain unresolved, and no external configuration or source is opened.
func pyprojectSourcePolicy(ctx context.Context, root *jsonconfig.Node, poetryTables []poetryDependencyTable) pyprojectSources {
	tool := root.Get("tool")
	p := uvSourcePolicy(ctx, tool.Get("uv"))
	indexes, defaultPublic, ok := poetryIndexes(tool.Get("poetry").Get("source"))
	p.poetryIndexes = indexes
	p.poetryDefaultPublic = defaultPublic
	p.valid = p.valid && ok

	if len(poetryTables) != 0 {
		p.poetryOverrides = poetrySourceOverrides(root, poetryTables, indexes)
	}

	return p
}

func uvSourcePolicy(ctx context.Context, uv *jsonconfig.Node) pyprojectSources {
	p := pyprojectSources{indexes: make(map[string]bool), packages: make(map[string]*jsonconfig.Node), defaultPublic: true, valid: true}

	if uv != nil && uv.Kind != jsonconfig.KindObject {
		return pyprojectSources{}
	}

	if sources := uv.Get("sources"); sources != nil {
		if sources.Kind != jsonconfig.KindObject {
			return pyprojectSources{}
		}

		for _, source := range sources.Members {
			if !pythonDependencyName(source.Key) {
				return pyprojectSources{}
			}

			name := normalizePyPIName(source.Key)
			if _, duplicate := p.packages[name]; duplicate || ctx.Err() != nil {
				return pyprojectSources{}
			}

			p.packages[name] = source.Value
		}
	}

	if indexes := uv.Get("index"); indexes != nil {
		if indexes.Kind != jsonconfig.KindArray {
			return pyprojectSources{}
		}

		defaults := 0
		for _, index := range indexes.Elements {
			if ctx.Err() != nil || !p.addIndex(index, &defaults) {
				return pyprojectSources{}
			}
		}
	}

	p.valid = p.applyUVOptions(uv)

	return p
}

func (p *pyprojectSources) applyUVOptions(uv *jsonconfig.Node) bool {
	// Legacy uv index options can also redirect PEP 621
	// declarations. Unsupported configuration is retained without public identity.
	if address := uv.Get("index-url"); address != nil {
		value, ok := address.Text()
		p.defaultPublic = p.defaultPublic && ok && publicPythonRegistry(value)
	}

	if extra := uv.Get("extra-index-url"); extra != nil {
		if extra.Kind != jsonconfig.KindArray {
			return false
		}

		for _, address := range extra.Elements {
			value, ok := address.Text()
			p.defaultPublic = p.defaultPublic && ok && publicPythonRegistry(value)
		}
	}

	if !emptyOptionLists(uv, "find-links", "proxy-index") {
		return false
	}

	if noIndex := uv.Get("no-index"); noIndex != nil && (noIndex.Kind != jsonconfig.KindBool || noIndex.Bool) {
		return false
	}

	if noSources := uv.Get("no-sources"); noSources != nil {
		if noSources.Kind != jsonconfig.KindBool {
			return false
		}

		if noSources.Bool {
			p.packages = nil
		}
	}

	return true
}

func emptyOptionLists(node *jsonconfig.Node, keys ...string) bool {
	for _, key := range keys {
		if options := node.Get(key); options != nil && (options.Kind != jsonconfig.KindArray || len(options.Elements) != 0) {
			return false
		}
	}

	return true
}

// A named Poetry index is usable as public evidence only when its configured
// origin is PyPI. Other non-explicit indexes may also supply unqualified pins.
func poetryIndexes(sources *jsonconfig.Node) (map[string]bool, bool, bool) {
	if sources == nil {
		return map[string]bool{"pypi": true}, true, true
	}

	if sources.Kind != jsonconfig.KindArray {
		return nil, false, false
	}

	indexes := make(map[string]bool, len(sources.Elements))
	primary, usable, defaultPublic := false, false, true

	for _, source := range sources.Elements {
		name, named := source.Get("name").Text()

		name = strings.ToLower(name)
		if _, exists := indexes[name]; !named || name == "" || exists {
			return nil, false, false
		}

		priority := "primary"

		if n := source.Get("priority"); n != nil {
			value, ok := n.Text()
			if !ok || !slices.Contains([]string{"primary", "supplemental", "explicit"}, value) {
				return nil, false, false
			}

			priority = value
		}

		address, hasURL := source.Get("url").Text()
		public := publicPythonRegistry(address)

		if name == "pypi" {
			if source.Get("url") != nil {
				return nil, false, false
			}

			public = true
		} else if !hasURL || address == "" {
			return nil, false, false
		}

		indexes[name] = public
		primary = primary || priority == "primary"
		usable = usable || priority != "explicit"
		defaultPublic = defaultPublic && (priority == "explicit" || public)
	}

	if _, configured := indexes["pypi"]; !primary && !configured {
		indexes["pypi"] = true
		usable = true
	}

	return indexes, defaultPublic, usable
}

func pdmPublicSources(pdm *jsonconfig.Node) bool {
	if resolution := pdm.Get("resolution"); resolution != nil {
		if resolution.Kind != jsonconfig.KindObject || !emptyTable(resolution.Get("overrides")) {
			return false
		}
	}

	sources := pdm.Get("source")
	if sources == nil {
		return true
	}

	if sources.Kind != jsonconfig.KindArray {
		return false
	}

	for _, source := range sources.Elements {
		name, named := source.Get("name").Text()
		address, ok := source.Get("url").Text()

		if !named || name == "" || !ok || !publicPythonRegistry(address) {
			return false
		}

		if kind := source.Get("type"); kind != nil {
			if value, ok := kind.Text(); !ok || value != "index" {
				return false
			}
		}
	}

	return true
}

func hatchPublicSources(ctx context.Context, hatch, uv *jsonconfig.Node) bool {
	if hatch == nil {
		return true
	}

	if !emptyTable(hatch.Get("sources")) {
		return false
	}

	envs := hatch.Get("envs")
	if envs == nil {
		return true
	}

	if envs.Kind != jsonconfig.KindObject {
		return false
	}

	// The virtual environment can use uv's pip interface. Its nested settings
	// may specify a different index from the project resolver.
	uvPip := uv.Get("pip")
	if uv.Get("torch-backend") != nil || uvPip.Get("torch-backend") != nil {
		return false
	}

	if uvPip != nil {
		pip := uvSourcePolicy(ctx, uvPip)
		if !pip.valid || !pip.defaultPublic || len(pip.packages) != 0 {
			return false
		}
	}

	// Sources and installer settings may be inherited. Preserve exact public
	// coordinates only when the captured environments show no override.
	return !slices.ContainsFunc(envs.Members, func(env jsonconfig.Member) bool {
		return !hatchEnvironmentPublic(env.Value)
	})
}

func hatchEnvironmentPublic(env *jsonconfig.Node) bool {
	if env.Kind != jsonconfig.KindObject || !emptyTable(env.Get("sources")) {
		return false
	}

	if kind := env.Get("type"); kind != nil {
		if value, ok := kind.Text(); !ok || value != "virtual" {
			return false
		}
	}

	if installer := env.Get("installer"); installer != nil {
		if value, ok := installer.Text(); !ok || value != "pip" && value != "uv" {
			return false
		}
	}

	if variables := env.Get("env-vars"); variables != nil {
		if variables.Kind != jsonconfig.KindObject || slices.ContainsFunc(variables.Members, func(v jsonconfig.Member) bool {
			return pythonInstallerSourceVariable(v.Key)
		}) {
			return false
		}
	}

	redirect := false

	valid := visitHatchOverrides(env.Get("overrides"), func(option jsonconfig.Member) {
		switch strings.TrimPrefix(option.Key, "set-") {
		case "sources", "type", "installer":
			redirect = true
		case "env-vars":
			redirect = redirect || hatchInstallerOverride(option.Value)
		}
	})

	return valid && !redirect
}

func emptyTable(n *jsonconfig.Node) bool {
	return n == nil || n.Kind == jsonconfig.KindObject && len(n.Members) == 0
}

func isStringList(n *jsonconfig.Node) bool {
	return n.Kind == jsonconfig.KindArray && !slices.ContainsFunc(n.Elements, func(item *jsonconfig.Node) bool {
		return item.Kind != jsonconfig.KindString
	})
}

func (p *pyprojectSources) addIndex(index *jsonconfig.Node, defaults *int) bool {
	address, ok := index.Get("url").Text()
	if index.Kind != jsonconfig.KindObject || !ok || address == "" {
		return false
	}

	for _, flag := range []string{"explicit", "default"} {
		if value := index.Get(flag); value != nil && value.Kind != jsonconfig.KindBool {
			return false
		}
	}

	explicit := index.Get("explicit") != nil && index.Get("explicit").Bool

	isDefault := index.Get("default") != nil && index.Get("default").Bool
	if isDefault {
		*defaults++
		if *defaults > 1 {
			return false
		}
	}

	format, simple := index.Get("format").Text()
	public := publicPythonRegistry(address) && (index.Get("format") == nil || simple && format == "simple")

	if explicit && isDefault {
		p.defaultPublic = false
	}

	if !explicit || isDefault {
		p.defaultPublic = p.defaultPublic && public
	}

	if name := index.Get("name"); name != nil {
		value, named := name.Text()
		if _, duplicate := p.indexes[value]; !named || value == "" || duplicate {
			return false
		}

		p.indexes[value] = public
	}

	return true
}

func (p pyprojectSources) permits(pkg string) bool {
	name := normalizePyPIName(pkg)
	if !p.valid || !p.poetryDefaultPublic || p.poetryOverrides.any[name] {
		return false
	}

	if len(p.packages) == 0 {
		return p.defaultPublic
	}

	source := p.packages[name]
	if source == nil {
		return p.defaultPublic
	}

	// Even a public index with a marker/extra/group is conditional; do not
	// infer which branch a resolver would choose from a captured declaration.
	if source.Kind != jsonconfig.KindObject || len(source.Members) != 1 {
		return false
	}

	index, ok := source.Get("index").Text()

	return ok && p.indexes[index]
}

func (p pyprojectSources) permitsPoetry(group, pkg string, publicIndex bool) bool {
	if publicIndex {
		return p.valid && !p.poetryOverrides.groups[group][normalizePyPIName(pkg)]
	}

	return p.permits(pkg)
}
