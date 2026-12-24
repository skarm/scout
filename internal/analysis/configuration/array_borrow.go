package configuration

import "slices"

// A borrow is a property of all uses of a binding, independent of the
// element type. A positive result is useful only at a call for which we
// also know that every reaching allocation is a fresh array.
func (s *script) arrayBorrow(id *jsNode, depth int) bool {
	if id == nil || id.Kind != "identifier" || depth >= 32 || s.indirectBindings || !s.step() {
		return false
	}

	sc := s.owner(id)
	if sc == nil {
		return false
	}

	key := callbackBinding{sc, s.text(id)}
	if known, ok := s.borrows[key]; ok {
		return known
	}

	if s.borrows == nil {
		s.borrows = map[callbackBinding]bool{}
	}
	// Recursive forwarding does not provide an independent proof.
	s.borrows[key] = false

	init := sc.values[key.name]
	if init == nil || init.Invalid || sc.boundary == nil || (init.Kind != "array" && init.Kind != "required_parameter") || !s.arrayArgument(id, true) || s.sharedMutations().prototype {
		return false
	}

	refs := s.recordReferences(sc.boundary)[key]
	if len(refs) == 0 {
		return false
	}

	for _, r := range refs {
		if r.node.Invalid || !s.step() || !s.borrowUse(r, init, depth) {
			return false
		}
	}

	s.borrows[key] = true

	return true
}

func (s *script) borrowUse(r recordUse, init *jsNode, depth int) bool {
	n, p := r.node, r.parent
	if p == nil || n.Kind != "identifier" {
		return false
	}

	switch p.Kind {
	case "required_parameter":
		return p == init && p.Child("pattern") == n && p.Child("value") == nil && len(s.owner(n).changed[s.text(n)]) == 0
	case "variable_declarator":
		return !s.varNodes[p] && p.Child("name") == n && p.Child("value") == init && !s.exportedReceiver(p)
	case "assignment_expression":
		rhs := p.Child("right")
		return init.Kind == "array" && p.Child("left") == n && rhs != nil && rhs.Kind == "array" && r.outer != nil && r.outer.Kind == "expression_statement"
	case "member_expression":
		return s.borrowMember(r)
	case "subscript_expression":
		return p.Child("object") == n && s.memberName(p) == "[numeric]" && r.outer != nil && r.outer.Kind == "arguments"
	case "for_in_statement":
		return p.Child("right") == n
	case "spread_element":
		return r.outer != nil && r.outer.Kind == "array"
	case "arguments":
		return s.borrowCall(n, r.outer, depth)
	case "arrow_function":
		return s.borrowProvider(r, depth)
	}

	return false
}

func (s *script) borrowMember(r recordUse) bool {
	n, p := r.node, r.parent
	if p.Child("object") != n {
		return false
	}

	switch s.memberName(p) {
	case "length":
		return true
	case "join":
		return r.outer != nil && r.outer.Kind == "call_expression" && r.outer.Child("function") == p
	}

	return s.traversal(n, p, r.outer) != ""
}

// Only the unmodified global functions have a read-only contract. Other
// calls must resolve to a captured declaration with a simple parameter.
func (s *script) borrowCall(n, call *jsNode, depth int) bool {
	if call == nil || call.Kind != "call_expression" {
		return false
	}

	fn := call.Child("function")
	if fn != nil && fn.Kind == "member_expression" {
		obj := fn.Child("object")
		kind, method := s.builtinGlobal(obj), s.memberName(fn)

		changed := s.sharedMutations()

		return (kind == "console" && !changed.console && standardMethod(kind, method) || kind == "Array" && !changed.array && method == "isArray") && !s.overridden(obj, method)
	}

	other, id := s.borrowParameter(n, call)

	return other != nil && other.arrayBorrow(id, depth+1)
}

func (s *script) borrowParameter(n, call *jsNode) (*script, *jsNode) {
	fn := call.Child("function")
	if fn == nil || fn.Kind != "identifier" {
		return nil, nil
	}

	sc := s.owner(fn)
	if sc == nil || len(sc.changed[s.text(fn)]) != 0 {
		return nil, nil
	}

	other, target := s, sc.values[s.text(fn)]
	if mod, name := s.importedSymbol(fn); mod != "" && s.graph != nil {
		other, target = s.graph.target(s, mod, name)
		if other == nil || len(other.scopes[other.root].changed[name]) != 0 {
			return nil, nil
		}
	}

	if target == nil || target.Kind != "function_declaration" || other.indirectBindings {
		return nil, nil
	}

	i := slices.Index(directArguments(jsArgs(call.Child("arguments"))), n)

	params := jsArgs(target.Child("parameters"))
	if i < 0 || i >= len(params) || params[i].Kind != "required_parameter" || params[i].Child("value") != nil {
		return nil, nil
	}

	id := params[i].Child("pattern")
	if id == nil || id.Kind != "identifier" || other.owner(id) == nil || other.owner(id).values[other.text(id)] != params[i] {
		return nil, nil
	}

	return other, id
}

// A zero-argument supplier is private only if the containing literal is
// passed directly and the consumer never extracts or publishes its fields.
func (s *script) borrowProvider(r recordUse, depth int) bool {
	arrow, pair, obj := r.parent, r.outer, r.call
	if arrow.Child("parameter") != nil || arrow.Child("body") != r.node || pair == nil || pair.Kind != "pair" || obj == nil || obj.Kind != "object" || len(jsArgs(arrow.Child("parameters"))) != 0 {
		return false
	}

	key := s.key(pair.Child("key"))
	seen := map[string]bool{}

	for _, p := range jsArgs(obj) {
		if !s.step() || p.Kind != "pair" || p.Child("key") == nil || p.Child("key").Kind != "property_identifier" || p.Child("value") == nil || p.Child("value").Kind != "arrow_function" {
			return false
		}

		name := s.key(p.Child("key"))
		if name == "" || name == "__proto__" || seen[name] {
			return false
		}

		seen[name] = true
	}

	for _, call := range s.calls {
		if !s.step() {
			return false
		}

		if call.Start >= obj.Start || call.End <= obj.End {
			continue
		}

		other, id := s.borrowParameter(obj, call)
		if other != nil {
			return other.providerUses(id, key, seen, depth)
		}
	}

	return false
}

func (s *script) providerUses(id *jsNode, key string, fields map[string]bool, depth int) bool {
	sc := s.owner(id)
	if sc == nil || len(sc.changed[s.text(id)]) != 0 {
		return false
	}

	refs := s.recordReferences(sc.boundary)[callbackBinding{sc, s.text(id)}]
	for _, r := range refs {
		if !s.step() {
			return false
		}

		if r.node == id {
			continue
		}

		if r.parent == nil || r.parent.Kind != "member_expression" || r.parent.Child("object") != r.node || !fields[s.memberName(r.parent)] || r.outer == nil || r.outer.Kind != "call_expression" || r.outer.Child("function") != r.parent {
			return false
		}

		if s.memberName(r.parent) == key && (r.call == nil || r.call.Kind != "arguments" || !s.borrowResult(r.outer, depth)) {
			return false
		}
	}

	return len(refs) > 0
}

func (s *script) borrowResult(result *jsNode, depth int) bool {
	for _, call := range s.calls {
		if !s.step() {
			return false
		}

		if call.Start < result.Start && call.End > result.End && slices.Contains(jsArgs(call.Child("arguments")), result) {
			return s.borrowCall(result, call, depth)
		}
	}

	return false
}

func (s *script) borrowedArgument(n *jsNode, kind string) bool {
	if n.Kind != "identifier" {
		return false
	}

	sc := s.owner(n)
	if sc == nil {
		return false
	}

	v := sc.values[s.text(n)]

	return v != nil && (kind == projectedArgument || v.Kind == "array" && s.arrayArgument(n, false)) && s.arrayBorrow(n, 0)
}
