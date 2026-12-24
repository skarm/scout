package configuration

// Model only an executor whose sole action is a callback-based read. The
// resolver cannot escape through a path or options expression. The callback
// rejects on error and passes the unmodified second argument on success.
func (s *script) readPromise(n *jsNode) string {
	if n == nil || n.Kind != "new_expression" || s.builtinGlobal(n.Child("constructor")) != "Promise" {
		return ""
	}

	args := jsArgs(n.Child("arguments"))
	if len(args) != 1 {
		return ""
	}

	executor := args[0]

	settled := s.readParameters(executor)
	if settled == nil {
		return ""
	}

	read := readExpression(executor.Child("body"))
	if read == nil || read.Kind != "call_expression" {
		return ""
	}

	module, name := s.readBinding(read.Child("function"))
	if module != "fs" || name != "readFile" {
		return ""
	}

	inputs := jsArgs(read.Child("arguments"))
	if len(inputs) < 2 || len(inputs) > 3 {
		return ""
	}

	for _, v := range inputs[:len(inputs)-1] {
		if !s.readInput(v, s.scopes[executor]) {
			return ""
		}
	}

	cb := inputs[len(inputs)-1]
	if !s.readSettlement(cb, settled) {
		return ""
	}

	kind := "buffer"
	if len(inputs) == 3 {
		kind = s.agreeNodeType(inputs[1], s.readOption)
	}

	if kind != "buffer" {
		return kind
	}

	if s.mutations["then"] || s.mutations["*"] || s.changedProperty(mutationIdentity{symbol: "prototype:object"}, "then") {
		return ""
	}

	return "buffer"
}

func (s *script) readParameters(fn *jsNode) []*jsNode {
	if fn == nil || fn.Kind != "arrow_function" && fn.Kind != "function_expression" || fn.Child("name") != nil {
		return nil
	}

	params := jsArgs(fn.Child("parameters"))
	if len(params) != 2 {
		return nil
	}

	for i, p := range params {
		if p.Kind == "required_parameter" && p.Child("value") == nil {
			p = p.Child("pattern")
		}

		if p == nil || p.Kind != "identifier" || s.owner(p) != s.scopes[fn] {
			return nil
		}

		params[i] = p
	}

	if s.text(params[0]) == s.text(params[1]) {
		return nil
	}

	return params
}

func (s *script) readInput(n *jsNode, local *scope) bool {
	if n == nil || !s.step() {
		return false
	}

	switch n.Kind {
	case "identifier", "shorthand_property_identifier":
		return s.owner(n) != local && s.text(n) != "arguments"
	case "string", "number", "null", "true", "false":
		return true
	case "member_expression":
		return s.readInput(n.Child("object"), local)
	case "object":
		for _, field := range jsArgs(n) {
			if field.Kind == "pair" && field.Child("key") != nil && field.Child("key").Kind != "computed_property_name" {
				field = field.Child("value")
			}

			if !s.readInput(field, local) {
				return false
			}
		}

		return true
	}

	return false
}

func readExpression(n *jsNode) *jsNode {
	for n != nil {
		switch n.Kind {
		case "statement_block", "expression_statement", "parenthesized_expression":
			items := jsArgs(n)
			if len(items) != 1 {
				return nil
			}

			n = items[0]
		case "return_statement", "else_clause":
			items := jsArgs(n)
			if len(items) != 2 {
				return nil
			}

			n = items[1]
		default:
			return n
		}
	}

	return nil
}

func (s *script) readSettlement(cb *jsNode, settled []*jsNode) bool {
	params := s.readParameters(cb)
	if params == nil {
		return false
	}

	body := readExpression(cb.Child("body"))
	if body == nil || body.Kind != "ternary_expression" && body.Kind != "if_statement" {
		return false
	}

	if !s.readBindingUse(readExpression(body.Child("condition")), params[0]) {
		return false
	}

	return s.settlesRead(body.Child("consequence"), settled[1], params[0]) && s.settlesRead(body.Child("alternative"), settled[0], params[1])
}

func (s *script) settlesRead(n, fn, value *jsNode) bool {
	call := readExpression(n)
	if call == nil || call.Kind != "call_expression" || !s.readBindingUse(call.Child("function"), fn) {
		return false
	}

	args := jsArgs(call.Child("arguments"))

	return len(args) == 1 && s.readBindingUse(readExpression(args[0]), value)
}

func (s *script) readBindingUse(n, p *jsNode) bool {
	if n == nil || n.Kind != "identifier" || s.text(n) != s.text(p) {
		return false
	}

	sc := s.owner(n)

	return sc != nil && sc == s.owner(p) && len(sc.changed[s.text(n)]) == 0
}
