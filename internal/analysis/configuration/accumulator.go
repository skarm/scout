package configuration

// stringInvariant proves the initial value and every possible update have
// string type. It deliberately does not infer a constant or discard origins.
func (s *script) stringInvariant(use *jsNode) bool {
	if use.Kind != "identifier" {
		return false
	}

	sc := s.owner(use)
	if sc == nil {
		return false
	}

	name := s.text(use)
	initial := sc.values[name]

	writes := sc.changed[name]
	if initial == nil || len(writes) == 0 || len(writes) > 64 {
		return false
	}

	if result, ok := s.invariants[initial]; ok {
		return result
	}

	if s.invariants == nil {
		s.invariants = map[*jsNode]bool{}
	}

	s.invariants[initial] = false
	if s.builtinValue(initial, map[*jsNode]string{}) != "string" {
		return false
	}

	s.invariants[initial] = s.stringUpdates(sc, name, writes)

	return s.invariants[initial]
}

func (s *script) stringUpdates(sc *scope, name string, writes []*jsNode) bool {
	if s.varNodes[sc.values[name]] || s.indirectBindings {
		return false
	}

	for _, w := range writes {
		if !s.step() {
			return false
		}

		if w.Kind == "augmented_assignment_expression" && s.text(w.Child("operator")) == "+=" {
			continue
		}

		if w.Kind != "assignment_expression" || w.Child("left").Kind != "identifier" {
			return false
		}

		rhs := w.Child("right")

		seen := map[*jsNode]string{}
		if !s.seedString(rhs, sc, name, seen) || s.builtinValue(rhs, seen) != "string" {
			return false
		}
	}

	return true
}

func (s *script) seedString(n *jsNode, sc *scope, name string, seen map[*jsNode]string) bool {
	if n == nil || !s.step() {
		return false
	}

	if n.Kind == "identifier" && s.text(n) == name && s.owner(n) == sc {
		seen[n] = "string"
	}

	for _, c := range n.Children {
		if !s.seedString(c, sc, name, seen) {
			return false
		}
	}

	return true
}

func patternTargets(n *jsNode, visit func(*jsNode)) {
	if n == nil {
		return
	}

	switch n.Kind {
	case "identifier", "shorthand_property_identifier_pattern":
		visit(n)
	case "assignment_pattern", "object_assignment_pattern":
		patternTargets(n.Child("left"), visit)
	case "pair_pattern":
		patternTargets(n.Child("value"), visit)
	case "array_pattern", "object_pattern", "rest_pattern", "parenthesized_expression":
		for _, c := range n.Children {
			patternTargets(c, visit)
		}
	}
}

func (s *script) indexWrite(n *jsNode, sc *scope) *scope {
	lhs := n.Child("left")
	if n.Kind == "for_in_statement" {
		for _, c := range n.Children {
			if c.Kind == "const" || c.Kind == "let" {
				scope := &scope{parent: sc, boundary: sc.boundary, values: map[string]*jsNode{}, changed: map[string][]*jsNode{}}

				patternTargets(lhs, func(v *jsNode) { scope.values[s.text(v)] = nil })

				return scope
			}
		}
	}

	s.writes = append(s.writes, n)
	if lhs != nil && lhs.Kind != "identifier" {
		if s.targets == nil {
			s.targets = map[*jsNode]bool{}
		}

		patternTargets(lhs, func(v *jsNode) { s.targets[v] = true })
	}

	return sc
}

func (s *script) patternWrites(n, w *jsNode) {
	patternTargets(n, func(v *jsNode) {
		if sc := s.owner(v); sc != nil {
			key := s.text(v)
			sc.changed[key] = append(sc.changed[key], w)
		}
	})
}
