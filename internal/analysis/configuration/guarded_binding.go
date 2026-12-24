package configuration

// A bare truthiness guard excludes the uninitialized state of a lexical
// let in the positive branch. Only a single, earlier assignment in this
// invocation may supply its value. Never transfer this fact to a closure.
func (s *script) guardedInitialization(use, write *jsNode) bool {
	if write.Kind != "assignment_expression" || write.End > use.Start {
		return false
	}

	lhs := write.Child("left")

	sc := s.owner(use)
	if lhs == nil || lhs.Kind != "identifier" || sc == nil || s.owner(lhs) != sc || s.scopes[use].boundary != sc.boundary || s.scopes[write].boundary != sc.boundary {
		return false
	}

	declared := false

	for n := sc.boundary; n != nil && n != use; n = s.captureChild(n, use) {
		if !s.step() {
			return false
		}

		if (n.Kind == "statement_block" || n.Kind == "program") && s.scopes[n] == sc && s.uninitializedLet(n, write, s.text(use)) != nil {
			declared = true
		}

		if !declared || n.Kind != "if_statement" || n.Start < write.End {
			continue
		}

		test := n.Child("condition")
		if test != nil && test.Kind == "parenthesized_expression" {
			test = firstJS(test)
		}

		if test != nil && test.Kind == "identifier" && s.text(test) == s.text(use) && s.owner(test) == sc && s.captureChild(n, use) == n.Child("consequence") {
			return true
		}
	}

	return false
}
