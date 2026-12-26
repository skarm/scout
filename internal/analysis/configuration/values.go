package configuration

import (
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
			if w.Kind != "assignment_expression" || w.Child("left").Kind != "identifier" {
				defs[j] = nil
				ok = false
			} else {
				defs[j] = w.Child("right")
			}
		}
	}

	return defs, ok
}

func (f *frame) invokeChoices(n *jsNode, values []string, a alternatives) string {
	var result string

	for _, target := range a.nodes {
		module, name, _ := strings.Cut(f.s.imports[target], "#")
		if target.Kind == "member_expression" {
			obj := target.Child("object")
			source, export := f.s.importedSymbol(obj)

			method := f.s.text(target.Child("property"))
			if source != "" && method != "" {
				// A possible property write adds an alternative without
				// excluding the original member on other paths.
				if f.s.overridden(obj, method) {
					f.cause(n, "call_target")
					result = f.x.combine(result, f.x.combine(values...))
				}

				if packageSpecifier(source) != "" {
					f.x.cause(f.s, target, append(f.via, f.s.ref(n)), "external_implementation")
					result = f.x.combine(result, f.x.combine(values...))

					continue
				}

				if export == "default" && (source == "fs" || source == "fs/promises" || strings.HasPrefix(source, ".") && f.s.namespaces[f.s.resolve(obj)]) {
					args := jsArgs(n.Child("arguments"))
					result = f.x.combine(result, f.invokeModule(n, target, source, method, method, args, values))

					continue
				}
			}
		}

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

func (a alternatives) needsDispatch(fn, target *jsNode) bool {
	// Even a single aliased member needs its original receiver.
	if fn.Kind == "identifier" && target != nil && target.Kind == "member_expression" {
		return true
	}

	return len(a.nodes) > 1 || len(a.nodes) > 0 && (a.unknown || target != a.nodes[0])
}

// A receiver with several reaching assignments may refer to different
// modules or instances. Resolve each without choosing one as authoritative.
func (f *frame) receiverChoices(receiver *jsNode) alternatives {
	if receiver.Kind != "identifier" {
		if receiver.Kind == "ternary_expression" {
			return f.s.choices(receiver)
		}

		return alternatives{}
	}

	s := f.s

	owner := s.owner(receiver)
	if owner == nil {
		return alternatives{}
	}

	initial := owner.values[s.text(receiver)]
	if len(owner.changed[s.text(receiver)]) == 0 && (initial == nil || initial.Kind != "ternary_expression") || f.valueType(receiver) != "" || s.allArrays(receiver) {
		return alternatives{}
	}

	a := s.choices(receiver)
	if len(a.nodes) == 1 && !a.unknown {
		return alternatives{}
	}

	if len(owner.changed[s.text(receiver)]) == 0 {
		for _, candidate := range a.nodes {
			if candidate.Kind == "new_expression" || s.imports[candidate] != "" {
				return a
			}
		}
		// Preserve normal value and handle dispatch for data expressions.
		return alternatives{}
	}

	return a
}

func (f *frame) invokeReceivers(n, receiver *jsNode, method string, args []*jsNode, values []string, a alternatives) string {
	v := f.eval(receiver)
	f.observeCollection(n, n.Child("function"), receiver, values, v)

	var result string

	opaque := a.unknown
	if a.unknown {
		f.s.gap(receiver, "ambiguous_binding")
	}

	for _, candidate := range a.nodes {
		if f.x.left <= 0 {
			break
		}

		f.x.left--
		if module, export, ok := strings.Cut(f.s.imports[candidate], "#"); ok && export == "default" && (!strings.HasPrefix(module, ".") || f.s.namespaces[candidate]) {
			if f.s.overridden(candidate, method) || f.s.overridden(receiver, method) {
				f.cause(n, "call_target")

				opaque = true
			}

			result = f.x.combine(result, f.invokeModule(n, candidate, strings.TrimPrefix(module, "node:"), method, method, args, values))

			continue
		}

		if candidate.Kind == "new_expression" {
			if obj := f.construct(candidate); obj != nil {
				result = f.x.combine(result, f.method(obj, n, method, values))
				continue
			}
		}

		opaque = true
	}

	if opaque {
		if callbackSlot("string", method, 1) && len(args) > 1 && args[1].Kind != "string" && args[1].Kind != "template_string" {
			result = f.x.combine(result, f.forward(n, f.resolveCallback(args[1], 0), callbackInputs("string", method, v, f.x.combine(values...)), nil))
		}

		if callbackSlot("array", method, 0) && len(args) > 0 {
			return f.x.combine(result, f.collectionFallback(n, method, v, args, values))
		}

		f.cause(n, "unverified_receiver")
		f.callbacksFor(n, "", method, args)
		result = f.x.combine(result, v, f.x.combine(values...))
	}

	return result
}
