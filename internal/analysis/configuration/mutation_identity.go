package configuration

import "strings"

type mutationSearch struct {
	s    *script
	seen map[*jsNode]bool
}

func (s *script) mutationTargets(n *jsNode) []mutationIdentity {
	search := mutationSearch{s: s, seen: make(map[*jsNode]bool)}
	return search.targets(n)
}

func (m mutationSearch) targets(n *jsNode) []mutationIdentity {
	if n == nil || len(m.seen) >= 64 || !m.s.step() || m.seen[n] {
		return []mutationIdentity{{}}
	}

	m.seen[n] = true
	s := m.s

	var target mutationIdentity

	switch n.Kind {
	case "identifier", "shorthand_property_identifier":
		return m.identifier(n)
	case "member_expression", "subscript_expression":
		return m.member(n)
	case "ternary_expression":
		return append(m.targets(n.Child("consequence")), m.targets(n.Child("alternative"))...)
	case "as_expression", "satisfies_expression", "parenthesized_expression", "non_null_expression":
		return m.targets(firstJS(n))
	case "array", "object", "regex", "function_expression", "arrow_function", "class_declaration":
		target.node = n
	case "new_expression":
		ctor := n.Child("constructor")
		if ctor != nil && ctor.Kind == "identifier" && s.owner(ctor) == nil && freshConstructor(s.text(ctor)) {
			target.node, target.constructor = n, s.text(ctor)
		}
	case "call_expression":
		fn := n.Child("function")
		if s.memberName(fn) == "assign" && s.text(fn.Child("object")) == "Object" && s.owner(fn.Child("object")) == nil {
			// Retain the dependency on the standard return contract. A write
			// through this result can reach any object if assign was replaced.
			return append(m.targets(firstJS(n.Child("arguments"))), mutationIdentity{symbol: "return:Object.assign"})
		}
	}

	return []mutationIdentity{target}
}

func freshConstructor(name string) bool {
	switch name {
	case "Error", "TypeError", "RangeError", "ReferenceError", "URIError", "SyntaxError", "EvalError", "AggregateError", "Set", "Map", "Array", "Promise", "RegExp", "String", "Number":
		return true
	}

	return false
}

func globalIdentity(name string) mutationIdentity {
	switch name {
	case "globalThis", "global", "window", "self":
		return mutationIdentity{symbol: "global"}
	case "JSON", "Promise", "Math", "Array", "Object", "String", "Number", "Map", "Set", "RegExp", "console", "process", "Error", "Reflect":
		return mutationIdentity{symbol: "builtin:" + name}
	}

	return mutationIdentity{}
}

func (m mutationSearch) identifier(n *jsNode) []mutationIdentity {
	s := m.s

	sc := s.owner(n)
	if sc == nil {
		return []mutationIdentity{globalIdentity(s.text(n))}
	}
	// The mutation index is shared across calls. A formal parameter may have
	// a different receiver at every site, even when a current actual is known.
	if binding := sc.values[s.text(n)]; binding != nil && (binding.Kind == "required_parameter" || binding.Kind == "optional_parameter") {
		return []mutationIdentity{{}}
	}

	if module, name := s.importedSymbol(n); module != "" {
		switch {
		case module == "process" && name == "default":
			return []mutationIdentity{globalIdentity("process")}
		case module == "fs" && name == "promises" || module == "fs/promises" && name == "default":
			return []mutationIdentity{{symbol: "module:fs/promises"}}
		case module == "fs" && name == "default":
			return []mutationIdentity{{symbol: "module:fs"}}
		case pathLibrary(module):
			return []mutationIdentity{{symbol: "module:path"}}
		default:
			return []mutationIdentity{{}}
		}
	}

	defs, ok := s.definitions(n)
	if !ok || len(defs) == 0 {
		return []mutationIdentity{{}}
	}

	var result []mutationIdentity

	for _, def := range defs {
		if !s.step() {
			return []mutationIdentity{{}}
		}

		result = append(result, m.targets(def)...)
	}

	return result
}

func (m mutationSearch) member(n *jsNode) []mutationIdentity {
	if id := m.s.fieldIdentity(n); id.node != nil {
		return []mutationIdentity{id}
	}

	key := m.s.memberName(n)

	targets := m.targets(n.Child("object"))
	for i, t := range targets {
		switch {
		case t.symbol == "module:fs" && key == "promises":
			targets[i] = mutationIdentity{symbol: "module:fs/promises"}
		case t.symbol == "global":
			targets[i] = globalIdentity(key)
		case t.symbol == "module:path" && (key == "posix" || key == "win32"):
		case key == "prototype" && strings.HasPrefix(t.symbol, "builtin:"):
			name := strings.TrimPrefix(t.symbol, "builtin:")

			kind := constructorType(name)
			switch name {
			case "Object", "String", "Number", "Error":
				kind = strings.ToLower(name)
			}

			if kind == "" {
				targets[i] = mutationIdentity{}
			} else {
				targets[i] = mutationIdentity{symbol: "prototype:" + kind}
			}
		default:
			targets[i] = mutationIdentity{}
		}
	}

	return targets
}
