package cli

import (
	"errors"
	"strings"

	"github.com/skarm/scout/internal/commands/compat"

	"github.com/skarm/scout"
)

// checkSelection is a complete optional-check selection, not a patch to the
// configured checks. Set validates the entire list before replacing its value.
type checkSelection struct {
	value scout.Checks
}

func allStaticChecks() scout.Checks {
	return scout.Checks{Python: true, YAML: true, TOML: true, YARA: true, Patterns: true}
}

func checkFields(c *scout.Checks) map[string]*bool {
	return map[string]*bool{"python": &c.Python, "yaml": &c.YAML, "toml": &c.TOML, "yara": &c.YARA, "patterns": &c.Patterns}
}

func (s *checkSelection) String() string {
	fields := checkFields(&s.value)

	var names []string

	for name := range strings.SplitSeq(compat.StaticChecks, ",") {
		if *fields[name] {
			names = append(names, name)
		}
	}

	if len(names) == 0 {
		return "none"
	}

	return strings.Join(names, ",")
}

func checkSuggestions() []string {
	return append(strings.Split(compat.StaticChecks, ","), "none", compat.StaticChecks)
}

func checksSchema() object {
	names := strings.Split(compat.StaticChecks, ",")
	item := `\s*(` + strings.Join(names, "|") + `)\s*`

	unique := make([]object, 0, len(names))
	for _, name := range names {
		token := `\s*` + name + `\s*`
		unique = append(unique, object{"not": object{"pattern": `(^|,)` + token + `,([^,]*,)*` + token + `(,|$)`}})
	}

	return object{"type": "string", "pattern": "^(none|" + item + "(," + item + ")*)$", "allOf": unique}
}

func (s *checkSelection) Set(value string) error {
	var selected scout.Checks

	fields := checkFields(&selected)

	if value != "none" {
		for name := range strings.SplitSeq(value, ",") {
			field := fields[strings.TrimSpace(name)]
			if field == nil || *field {
				return errors.New("checks requires unique names from " + compat.StaticChecks + ", or none alone")
			}

			*field = true
		}
	}

	s.value = selected

	return nil
}
