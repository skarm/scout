package configuration

// A guard with an unconditional exit excludes its positive edge for the
// remaining statements of this block. It says nothing about a later event.
func (f *frame) block(n *jsNode) string {
	conditions, negated := f.conditions, f.negated
	defer func() { f.conditions, f.negated = conditions, negated; f.guards = nil }()

	var result string

	for _, stmt := range n.Children {
		if f.x.left <= 0 {
			break
		}

		result = f.x.combine(result, f.eval(stmt))
		if stmt.Kind == "if_statement" && stmt.Child("alternative") == nil && stmt.Child("condition") != nil && exitsBlock(stmt.Child("consequence")) && len(f.conditions) < 12 {
			f.conditions = append(f.conditions, f.s.ref(stmt.Child("condition")))
			f.negated = append(f.negated, true)
		}
	}

	return result
}

func exitsBlock(n *jsNode) bool {
	if n != nil && n.Kind == "statement_block" {
		children := jsArgs(n)
		if len(children) == 0 {
			return false
		}

		n = children[len(children)-1]
	}

	return n != nil && (n.Kind == "return_statement" || n.Kind == "throw_statement")
}

func (f *frame) capturedWrite(n, lhs *jsNode, value string) {
	if root := f.stateRootOfWrite(lhs); root != nil {
		f.effect(n, root, "field", "instance", n.Kind, []string{value})

		if root != lhs {
			f.retainElements(root, "set", []string{value})
		}
	}

	if lhs == nil || lhs.Kind != "identifier" {
		return
	}

	owner := f.s.owner(lhs)
	if owner == nil || f.s.scopes[n] == nil || owner.boundary == f.s.scopes[n].boundary {
		return
	}

	operation := f.s.text(n.Child("operator"))
	if n.Kind == "assignment_expression" {
		operation = "assign"
		if rhs := n.Child("right"); rhs != nil && rhs.Kind == "array" {
			operation = "replace_array"
			if emptyLiteral(rhs) {
				operation = "clear_array"
			}
		}
	}

	f.effect(n, lhs, "binding", "captured", operation, []string{value})
}
