package configuration

import (
	"slices"
	"strings"

	"github.com/skarm/scout/internal/syntax/scriptsyntax"
)

// Alternatives are disjunctive. Unknown branches coexist with known targets.
type alternatives struct {
	nodes   []*jsNode
	unknown bool
}

func (s *script) choices(n *jsNode) alternatives {
	var out alternatives

	seen := map[*jsNode]bool{}

	todo := []*jsNode{n}
	for len(todo) > 0 {
		v := todo[len(todo)-1]
		todo = todo[:len(todo)-1]

		if v == nil {
			out.unknown = true
			continue
		}

		if seen[v] {
			continue
		}

		if len(seen) >= 64 || !s.step() {
			out.unknown = true

			s.gap(n, "alternative_limit")

			break
		}

		seen[v] = true
		switch v.Kind {
		case "identifier", "shorthand_property_identifier":
			if s.imports[v] != "" {
				break
			}

			next, known := s.definitions(v)
			if !known {
				out.unknown = true
			}

			todo = append(todo, next...)

			continue
		case "ternary_expression":
			todo = append(todo, v.Child("consequence"), v.Child("alternative"))
			continue
		case "as_expression", "satisfies_expression", "parenthesized_expression", "non_null_expression":
			todo = append(todo, firstJS(v))
			continue
		}

		out.nodes = append(out.nodes, v)
	}

	if len(out.nodes) == 0 {
		out.unknown = true
	}

	return out
}

func (s *script) definitions(n *jsNode) ([]*jsNode, bool) {
	sc := s.owner(n)
	if sc == nil {
		return nil, false
	}

	name := s.text(n)

	writes := sc.changed[name]
	if len(writes) == 0 {
		return []*jsNode{s.binding(n)}, true
	}

	if s.flow == nil {
		s.flow = scriptsyntax.NewFlow(s.root, s.step)
		s.resolving = map[*jsNode]bool{}
	}

	defs, ok := s.possibleWrites(n, sc.values[name], writes)
	if !ok {
		s.gap(n, "binding_flow_unknown")
		return nil, false
	}

	for j, w := range defs {
		if w == nil {
			defs[j] = sc.values[name]
		} else {
			defs[j] = w.Child("right")
		}
	}

	return defs, true
}

func (a alternatives) functions() []*jsNode {
	return slices.DeleteFunc(slices.Clone(a.nodes), func(n *jsNode) bool { return n.Child("body") == nil || n.Kind == "class_declaration" })
}

func (f *frame) invokeChoices(n *jsNode, values []string, a alternatives) string {
	var result string

	for _, target := range a.nodes {
		module, name, _ := strings.Cut(f.s.imports[target], "#")
		if module == "" && target.Child("body") == nil {
			f.cause(n, "call_target")
		}

		result = f.x.combine(result, f.dispatch(n, target, strings.TrimPrefix(module, "node:"), name, values))
	}

	if a.unknown {
		f.cause(n, "call_target")
		result = f.x.combine(result, f.x.combine(values...))
	}

	return result
}

func (a alternatives) multiple(target *jsNode) bool {
	return len(a.nodes) > 1 || len(a.nodes) > 0 && (a.unknown || target != a.nodes[0])
}
