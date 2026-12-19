package dependencies

import (
	"net/url"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/textmatch"
	"github.com/skarm/scout/report"
)

func pythonDependencyName(name string) bool {
	return textmatch.Token(name, maxDependencyNameBytes, "_.-") &&
		textmatch.Alnum(name[0]) && textmatch.Alnum(name[len(name)-1])
}

func (c *tomlCollector) pdmGroups(groups *jsonconfig.Node, sources pyprojectSources) {
	if !c.table(groups) {
		return
	}

	for _, group := range groups.Members {
		c.requirementsList(group.Value, func(item *jsonconfig.Node) {
			text, _ := item.Text()
			name, direct := pdmDirectName(strings.TrimSpace(text))

			if !direct {
				c.requirement(item, sources, declaration{section: "pdm.dev-dependencies", group: group.Key})
				return
			}

			c.partial = true

			if pythonDependencyName(name) {
				c.add(name, "", report.VersionUnresolved, item, declaration{section: "pdm.dev-dependencies", group: group.Key, spec: text})
			}
		})
	}
}

// PDM's legacy development groups can contain editable requirements and VCS
// URLs. Only take an explicit distribution name from such declarations.
func pdmDirectName(text string) (string, bool) {
	editable := false

	for _, option := range []string{"-e", "--editable"} {
		if tail, ok := strings.CutPrefix(text, option); ok && strings.TrimLeft(tail, " \t") != tail {
			editable, text = true, strings.TrimSpace(tail)
			break
		}
	}

	if parts := requirement.FindStringSubmatch(text); parts != nil && strings.HasPrefix(parts[3], "@") {
		return parts[1], true
	}

	// Unnamed URL requirements may be followed by PEP 508 markers.
	target := text
	if end := strings.IndexAny(text, "; \t\r\n"); end >= 0 {
		target = text[:end]
	}

	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" {
		return "", editable || strings.Contains(target, "://")
	}

	params, err := url.ParseQuery(u.EscapedFragment())
	if err != nil || len(params["egg"]) != 1 {
		return "", true
	}

	name, _, _ := strings.Cut(params.Get("egg"), "[")

	return name, true
}

type poetryOrigins struct {
	any    map[string]bool
	groups map[string]map[string]bool
}

func (p poetryOrigins) add(group, pkg string) {
	name := normalizePyPIName(pkg)

	if p.groups[group] == nil {
		p.groups[group] = make(map[string]bool)
	}

	p.groups[group][name] = true
	p.any[name] = true
}

// Poetry enriches standard declarations with the tool table for their group.
// Across groups, a direct origin can satisfy a pin with no explicit source.
func poetrySourceOverrides(root *jsonconfig.Node, tables []poetryDependencyTable, indexes map[string]bool) poetryOrigins {
	origins := poetryOrigins{any: make(map[string]bool), groups: make(map[string]map[string]bool)}

	for _, table := range tables {
		if table.deps == nil {
			continue
		}

		for _, member := range table.deps.Members {
			if poetryAlternateConstraint(member.Value, indexes) {
				origins.add(table.group, member.Key)
			}
		}
	}

	project := root.Get("project")
	origins.addDirectList("main", project.Get("dependencies"))

	if optional := project.Get("optional-dependencies"); optional != nil {
		for _, extra := range optional.Members {
			origins.addDirectList("main", extra.Value)
		}
	}

	if groups := root.Get("dependency-groups"); groups != nil {
		for _, group := range groups.Members {
			origins.addDirectList(normalizePyPIName(group.Key), group.Value)
		}
	}

	return origins
}

func (p poetryOrigins) addDirectList(group string, n *jsonconfig.Node) {
	if n == nil {
		return
	}

	for _, item := range n.Elements {
		text, _ := item.Text()
		if parts := requirement.FindStringSubmatch(strings.TrimSpace(text)); parts != nil && strings.HasPrefix(parts[3], "@") {
			p.add(group, parts[1])
		}
	}
}

func poetryAlternateConstraint(n *jsonconfig.Node, indexes map[string]bool) bool {
	if poetryAlternateOrigin(n, indexes) {
		return true
	}

	for _, item := range n.Elements {
		if poetryAlternateOrigin(item, indexes) {
			return true
		}
	}

	return false
}

func poetryAlternateOrigin(n *jsonconfig.Node, indexes map[string]bool) bool {
	index := n.Get("source")
	name, _ := index.Text()

	return index != nil && !indexes[strings.ToLower(name)] ||
		n.Get("git") != nil || n.Get("url") != nil || n.Get("path") != nil || n.Get("file") != nil
}

// Each override option is nested under a source and a condition. An invalid
// branch leaves the others available for inventory.
func visitHatchOverrides(n *jsonconfig.Node, visit func(jsonconfig.Member)) bool {
	if n == nil {
		return true
	}

	if n.Kind != jsonconfig.KindObject {
		return false
	}

	valid := true

	for _, source := range n.Members {
		if source.Value.Kind != jsonconfig.KindObject {
			valid = false
			continue
		}

		for _, condition := range source.Value.Members {
			if condition.Value.Kind != jsonconfig.KindObject {
				valid = false
				continue
			}

			for _, option := range condition.Value.Members {
				visit(option)
			}
		}
	}

	return valid
}

func hatchInstallerOverride(n *jsonconfig.Node) bool {
	if n.Kind == jsonconfig.KindArray {
		return slices.ContainsFunc(n.Elements, hatchInstallerOverrideValue)
	}

	return hatchInstallerOverrideValue(n)
}

func hatchInstallerOverrideValue(n *jsonconfig.Node) bool {
	if assignment, ok := n.Text(); ok {
		name, _, _ := strings.Cut(assignment, "=")

		return pythonInstallerSourceVariable(strings.TrimSpace(name))
	}

	name, ok := n.Get("key").Text()

	return !ok || pythonInstallerSourceVariable(name)
}

func pythonInstallerSourceVariable(name string) bool {
	switch strings.ToUpper(name) {
	case "PIP_CONFIG_FILE", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_NO_INDEX", "PIP_FIND_LINKS",
		"PIP_CONSTRAINT", "PIP_BUILD_CONSTRAINT", "PIP_REQUIREMENT",
		"UV_CONFIG_FILE", "UV_INDEX", "UV_DEFAULT_INDEX", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL",
		"UV_NO_INDEX", "UV_FIND_LINKS", "UV_CONSTRAINT", "UV_BUILD_CONSTRAINT", "UV_OVERRIDE", "UV_TORCH_BACKEND":
		return true
	default:
		// Formatted keys can expand into an installer setting at runtime.
		return strings.ContainsRune(name, '{')
	}
}
