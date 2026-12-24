package configuration

// An inline arrow cannot observe the initial undefined value when its only
// assignment dominates creation and cannot repeat after the closure escapes.
func (s *script) initializedBeforeCapture(use, fn, w *jsNode) bool {
	if fn == nil || fn.Kind != "arrow_function" || w.Kind != "assignment_expression" || w.End > fn.Start {
		return false
	}

	lhs := w.Child("left")

	owner := s.owner(use)
	if lhs == nil || lhs.Kind != "identifier" || owner == nil || s.owner(lhs) != owner || s.scopes[w].boundary != owner.boundary {
		return false
	}

	if cached := s.reachingCache[use]; len(cached) == 1 && cached[0] == w {
		return true
	}

	outer := owner.boundary
	if !s.inlineArrow(outer, fn) {
		return false
	}

	declaration := s.captureDeclaration(outer, owner, w, fn, s.text(use))
	if declaration == nil || !s.flow.Dominates(declaration, w) || !s.flow.Dominates(w, fn) {
		return false
	}

	if s.reachingCache == nil {
		s.reachingCache = map[*jsNode][]*jsNode{}
	}

	s.reachingCache[use] = []*jsNode{w}

	return true
}

func (s *script) inlineArrow(outer, fn *jsNode) bool {
	var parent, grandparent *jsNode

	for n := outer; n != nil; n = s.captureChild(n, fn) {
		if n == fn {
			return parent != nil && parent.Kind == "arguments" && grandparent != nil && grandparent.Kind == "call_expression"
		}

		grandparent, parent = parent, n
	}

	return false
}

func (s *script) captureChild(n, target *jsNode) *jsNode {
	for _, c := range n.Children {
		if !s.step() {
			return nil
		}

		if c.Start <= target.Start && c.End >= target.End {
			return c
		}
	}

	return nil
}

func (s *script) captureDeclaration(outer *jsNode, owner *scope, w, fn *jsNode, name string) *jsNode {
	var declaration *jsNode

	for n := outer; n != nil; n = s.captureChild(n, w) {
		if n.Kind == "expression_statement" && firstJS(n) == w {
			return declaration
		}

		if n != outer {
			switch n.Kind {
			case "try_statement":
				if fn.Start < n.End || !s.captureTrySafe(n) {
					return nil
				}
			case "statement_block", "if_statement", "else_clause":
			default:
				return nil
			}
		}

		if (n.Kind == "statement_block" || n.Kind == "program") && s.scopes[n] == owner {
			declaration = s.uninitializedLet(n, w, name)
		}
	}

	return nil
}

func (s *script) uninitializedLet(block, w *jsNode, name string) *jsNode {
	for _, stmt := range block.Children {
		if !s.step() || stmt.Start >= w.Start {
			break
		}

		if stmt.Kind != "lexical_declaration" || stmt.Child("kind") == nil || stmt.Child("kind").Kind != "let" {
			continue
		}

		for _, decl := range stmt.Children {
			if !s.step() {
				return nil
			}

			if decl.Kind == "variable_declarator" && decl.Child("value") == nil && s.text(decl.Child("name")) == name {
				return decl
			}
		}
	}

	return nil
}

// Implicit exceptions (such as coercion while evaluating a binary operator)
// may bypass the assignment without an explicit throw edge in the CFG.
func (s *script) captureTrySafe(n *jsNode) bool {
	handler := n.Child("handler")
	if handler == nil {
		return true
	}

	body := handler.Child("body")
	if body == nil {
		return false
	}

	for _, statement := range body.Children {
		if !s.step() {
			return false
		}

		if statement.Kind == "throw_statement" || statement.Kind == "return_statement" {
			return true
		}
	}

	return false
}
