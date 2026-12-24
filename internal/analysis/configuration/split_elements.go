package configuration

// Indexing may yield undefined even for dense arrays. This fact only
// authorizes ordinary string dispatch on the non-throwing path.
func (f *frame) splitElement(n *jsNode) bool {
	s := f.s
	if s.indirectBindings || n == nil {
		return false
	}

	if n.Kind == "identifier" {
		sc := s.owner(n)
		if sc == nil || len(sc.changed[s.text(n)]) > 0 {
			return false
		}

		v := sc.values[s.text(n)]
		if v == nil || s.varNodes[v] || v.End > n.Start || s.scopes[v] == nil || s.scopes[v].boundary != sc.boundary {
			return false
		}

		n = v
	}

	if n.Kind != "subscript_expression" || !f.numericIndex(n.Child("index")) {
		return false
	}

	obj := n.Child("object")
	if obj == nil || obj.Kind != "identifier" {
		return false
	}

	sc := s.owner(obj)
	if sc == nil || len(sc.changed[s.text(obj)]) != 0 {
		return false
	}

	init := sc.values[s.text(obj)]
	if init == nil || init.Kind != "call_expression" || init.End > n.Start || s.sharedMutations().prototype {
		return false
	}

	return f.splitResult(init) && s.onlyStringReads(obj, sc)
}

func (f *frame) numericIndex(idx *jsNode) bool {
	if idx == nil {
		return false
	}

	if f.parameterType(idx) == "number" || idx.Kind == "number" {
		return true
	}

	if idx.Kind != "identifier" {
		return false
	}

	s := f.s

	sc := s.owner(idx)
	if sc == nil {
		return false
	}

	init := sc.values[s.text(idx)]
	if init == nil || s.varNodes[init] || init.Kind != "number" || init.End > idx.Start {
		return false
	}

	for _, w := range sc.changed[s.text(idx)] {
		if !s.step() || w.Kind != "update_expression" {
			return false
		}
	}

	return true
}
