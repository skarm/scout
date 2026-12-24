package configuration

// Trace fulfilled values only for a single definite return. Cleanup may
// reject the promise but must not supply a replacement return value.
func (s *script) asyncReturn(call *jsNode) string {
	if s.graph == nil || s.asyncDepth >= 12 || !s.step() {
		return ""
	}

	fn := call.Child("function")
	if fn == nil || fn.Kind != "identifier" {
		return ""
	}

	owner := s.owner(fn)
	if owner == nil || len(owner.changed[s.text(fn)]) != 0 {
		return ""
	}

	target := owner.values[s.text(fn)]

	other := s
	if mod, name := s.importedSymbol(fn); mod != "" {
		other, target = s.graph.target(s, mod, name)
		if other == nil || len(other.scopes[other.root].changed[name]) != 0 {
			return ""
		}
	}

	if target == nil || target.Kind != "function_declaration" {
		return ""
	}

	before := other.asyncDepth

	other.asyncDepth = s.asyncDepth + 1
	defer func() { other.asyncDepth = before }()

	expr := other.definiteReturn(target.Child("body"))
	if expr == nil {
		return ""
	}

	if expr.Kind == "call_expression" {
		if t := other.awaitedResult(expr); t != "" {
			return t
		}
	}

	if expr.Kind == "new_expression" {
		return other.readPromise(expr)
	}

	if expr.Kind == "await_expression" {
		if other == s {
			if kind := s.raceResult(expr, target, call); kind != "" {
				return kind
			}
		}

		return other.nodeResult(expr)
	}

	for _, c := range target.Children {
		if c.Kind == "async" {
			switch t := other.builtinValue(expr, map[*jsNode]string{}); t {
			case "string", "number":
				return t
			}
		}
	}

	return ""
}

func (s *script) definiteReturn(block *jsNode) *jsNode {
	if block == nil || !s.step() {
		return nil
	}

	if len(block.Children) > 64 {
		return nil
	}

	stmts := jsArgs(block)
	for i, stmt := range stmts {
		if !s.step() {
			return nil
		}

		if i < len(stmts)-1 {
			if stmt.Kind != "lexical_declaration" {
				return nil
			}

			continue
		}

		if stmt.Kind == "try_statement" {
			return s.cleanupReturn(stmt)
		}

		if stmt.Kind == "return_statement" {
			a := jsArgs(stmt)
			if len(a) == 2 {
				return a[1]
			}
		}
	}

	return nil
}

func (s *script) cleanupReturn(stmt *jsNode) *jsNode {
	if stmt.Child("handler") != nil || stmt.Child("body") == nil || len(jsArgs(stmt.Child("body"))) != 1 {
		return nil
	}

	final := stmt.Child("finalizer")
	if final == nil || final.Child("body") == nil {
		return nil
	}

	for _, v := range jsArgs(final.Child("body")) {
		if !s.step() || v.Kind != "expression_statement" {
			return nil
		}
	}

	if firstJS(stmt.Child("body")).Kind != "return_statement" {
		return nil
	}

	return s.definiteReturn(stmt.Child("body"))
}
