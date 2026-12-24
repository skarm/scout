package configuration

// A primitive return value is usable only if the function cannot fall
// through and every normal return has the same type. A thrown exception
// contributes no value. Do not follow returns inside nested functions.
func (s *script) commonReturn(body *jsNode, seen map[*jsNode]string) string {
	if !terminalStatement(body) {
		return ""
	}

	return s.returnAgreement(body, func(n *jsNode) string {
		t := s.builtinValue(n, seen)
		if t == "string" || t == "number" {
			return t
		}

		return ""
	})
}

func (s *script) returnAgreement(body *jsNode, infer func(*jsNode) string) string {
	kind := ""

	var visit func(*jsNode, int) bool

	visit = func(n *jsNode, depth int) bool {
		if n == nil || n.Invalid || depth >= 48 || !s.step() {
			return false
		}

		switch n.Kind {
		case "function_declaration", "function_expression", "arrow_function", "method_definition", "generator_function", "generator_function_declaration", "class_declaration", "class":
			return true
		case "return_statement":
			a := jsArgs(n)
			if len(a) != 2 {
				return false
			}

			t := infer(a[1])
			if t == "" || kind != "" && t != kind {
				return false
			}

			kind = t

			return true
		case "ERROR":
			return false
		}

		for _, c := range n.Children {
			if !visit(c, depth+1) {
				return false
			}
		}

		return true
	}
	if !visit(body, 0) {
		return ""
	}

	return kind
}

func terminalStatement(n *jsNode) bool { return returnsOrThrows(n, 0, false) }

func returnsOrThrows(n *jsNode, depth int, cleanup bool) bool {
	if n == nil || depth >= 24 {
		return false
	}

	switch n.Kind {
	case "return_statement", "throw_statement":
		return true
	case "statement_block":
		a := jsArgs(n)
		return len(a) > 0 && returnsOrThrows(a[len(a)-1], depth+1, cleanup)
	case "try_statement":
		handler := n.Child("handler")
		return (cleanup || n.Child("finalizer") == nil) && returnsOrThrows(n.Child("body"), depth+1, cleanup) && (handler == nil || returnsOrThrows(handler.Child("body"), depth+1, cleanup))
	}

	return false
}
