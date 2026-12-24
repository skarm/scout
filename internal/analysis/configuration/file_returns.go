package configuration

import "slices"

// A fresh filesystem result may cross a synchronous wrapper, including a
// callback invoked inside try/finally. Check every normal return. Never use
// a TypeScript return annotation as evidence about the implementation.
type fileReturn struct {
	s        *script
	caller   *script
	call, fn *jsNode
	depth    int
}

func (s *script) freshFileResult(call *jsNode, awaited bool) string {
	if call == nil || call.Kind != "call_expression" || s.indirectBindings {
		return ""
	}

	writes := s.sharedMutations()
	if writes.fs || writes.prototype {
		return ""
	}

	return (fileReturn{s: s}).result(call, awaited)
}

func (r fileReturn) result(n *jsNode, awaited bool) string {
	s := r.s
	if n == nil || n.Kind != "call_expression" || n.Invalid || r.depth >= 10 || !s.step() {
		return ""
	}

	fn := n.Child("function")
	if fn == nil || fn.Kind != "identifier" && fn.Kind != "member_expression" {
		return ""
	}

	if fn.Kind != "identifier" || s.importedFS(fn) {
		return s.freshSyncRead(n)
	}

	sc := s.owner(fn)
	if sc == nil || len(sc.changed[s.text(fn)]) != 0 {
		return ""
	}

	target, other := sc.values[s.text(fn)], s
	if mod, name := s.importedSymbol(fn); mod != "" && s.graph != nil {
		other, target = s.graph.target(s, mod, name)
		if other == nil || len(other.scopes[other.root].changed[name]) != 0 {
			return ""
		}
	}

	if target == nil || other.indirectBindings {
		return ""
	}

	if target.Kind == "required_parameter" {
		return r.callback(target)
	}

	if target.Kind != "function_declaration" {
		return ""
	}

	child := fileReturn{s: other, caller: s, fn: target, call: n, depth: r.depth + 1}

	return child.returnKind(awaited)
}

func (s *script) importedFS(fn *jsNode) bool {
	module, _ := s.importedSymbol(fn)
	return module == "fs"
}

func (s *script) freshSyncRead(n *jsNode) string {
	fn := n.Child("function")
	if fn == nil || n.Kind != "call_expression" {
		return ""
	}

	if fn.Kind == "member_expression" && !directMember(n, fn) {
		return ""
	}

	mod, name := s.readBinding(fn)
	if mod != "fs" {
		return ""
	}

	switch name {
	case "readdirSync":
		if s.directoryResult(n, false) != "" {
			return "array"
		}
	case "statSync", "lstatSync", "fstatSync":
		args := jsArgs(n.Child("arguments"))
		if len(args) == 1 && args[0].Kind != "spread_element" {
			return "stats"
		}
	}

	return ""
}

func (r fileReturn) callback(param *jsNode) string {
	if r.caller == nil || r.call == nil || param.Child("value") != nil {
		return ""
	}

	i := slices.Index(jsArgs(r.fn.Child("parameters")), param)

	args := directArguments(jsArgs(r.call.Child("arguments")))
	if i < 0 || i >= len(args) || args[i].Kind != "arrow_function" {
		return ""
	}

	child := fileReturn{s: r.caller, fn: args[i], depth: r.depth + 1}

	return child.returnKind(false)
}

func (r fileReturn) returnKind(awaited bool) string {
	for _, c := range r.fn.Children {
		if c.Kind == "*" || c.Kind == "async" && !awaited {
			return ""
		}
	}

	body := r.fn.Child("body")
	if body == nil {
		return ""
	}

	if body.Kind != "statement_block" {
		return r.result(body, false)
	}

	if !returnsOrThrows(body, 0, true) {
		return ""
	}

	return r.s.returnAgreement(body, func(n *jsNode) string {
		if n.Kind == "identifier" && r.s.localListing(n) {
			return "array"
		}

		return r.result(n, false)
	})
}

// Iterating may change the entries, so retain only the array identity.
func (s *script) localListing(use *jsNode) bool {
	sc := s.owner(use)
	if sc == nil || sc.boundary != s.scopes[use].boundary {
		return false
	}

	name := s.text(use)
	init := sc.values[name]

	var write *jsNode

	if writes := sc.changed[name]; len(writes) > 0 {
		if init != nil || len(writes) != 1 {
			return false
		}

		write = writes[0]
		if write.Kind != "assignment_expression" || !s.listingAssigned(use, write, sc) {
			return false
		}

		init = write.Child("right")
	}

	if init == nil || init.End > use.Start || s.freshSyncRead(init) != "array" {
		return false
	}

	found := false

	for _, ref := range s.recordReferences(sc.boundary)[callbackBinding{sc, name}] {
		if !s.step() || ref.parent == nil {
			return false
		}

		switch {
		case ref.node == use:
			found = true
		case ref.parent == write && ref.outer != nil && ref.outer.Kind == "expression_statement":
		case ref.parent.Kind == "variable_declarator" && ref.parent.Child("name") == ref.node && !s.varNodes[ref.parent]:
		case ref.parent.Kind == "for_in_statement" && ref.parent.Child("right") == ref.node:
		default:
			return false
		}
	}

	return found
}

func (s *script) statsMode(obj *jsNode) bool {
	if obj == nil {
		return false
	}

	if obj.Kind == "call_expression" {
		return s.freshFileResult(obj, false) == "stats"
	}

	if obj.Kind != "identifier" {
		return false
	}

	sc := s.owner(obj)
	if sc == nil || sc.boundary != s.scopes[obj].boundary || len(sc.changed[s.text(obj)]) != 0 {
		return false
	}

	init := sc.values[s.text(obj)]
	if init == nil || init.End > obj.Start || s.freshFileResult(init, false) != "stats" {
		return false
	}

	found := false

	for _, r := range s.recordReferences(sc.boundary)[callbackBinding{sc, s.text(obj)}] {
		if !s.step() || r.parent == nil {
			return false
		}

		if r.node == obj {
			found = true
			continue
		}

		if r.parent.Kind == "variable_declarator" && r.parent.Child("name") == r.node && !s.varNodes[r.parent] && !s.exportedReceiver(r.parent) {
			continue
		}

		if r.parent.Kind != "member_expression" || r.parent.Child("object") != r.node || r.outer == nil {
			return false
		}

		if r.outer.Kind == "pair" && r.outer.Child("value") == r.parent {
			continue
		}

		if r.outer.Kind != "call_expression" || r.outer.Child("function") != r.parent {
			return false
		}

		switch s.memberName(r.parent) {
		case "isFile", "isDirectory":
		default:
			return false
		}
	}

	return found
}

func (s *script) listingAssigned(use, write *jsNode, sc *scope) bool {
	block := sc.boundary.Child("body")
	if block == nil || s.scopes[block] != sc || s.uninitializedLet(block, write, s.text(use)) == nil {
		return false
	}

	for _, stmt := range jsArgs(block) {
		if !s.step() || stmt.End > use.Start {
			return false
		}

		if stmt.Kind != "try_statement" {
			continue
		}

		body := jsArgs(stmt.Child("body"))

		handler := stmt.Child("handler")
		if len(body) == 1 && body[0].Kind == "expression_statement" && firstJS(body[0]) == write && (handler == nil || terminalStatement(handler.Child("body"))) {
			return true
		}
	}

	return false
}

// Retain the identity only at a direct use. A stored promise or an alias
// could have exposed the returned array before the method dispatch.
func (s *script) freshListingReceiver(n *jsNode) bool {
	if n == nil {
		return false
	}

	if n.Kind == "identifier" {
		init := s.unsharedInitializer(n)
		if init == nil || s.owner(n).values[s.text(n)] != init || !s.privateListing(n) {
			return false
		}

		n = init
	}

	if n.Kind == "await_expression" {
		for _, c := range n.Children {
			if c.Kind == "call_expression" {
				return s.freshFileResult(c, true) == "array"
			}
		}

		return false
	}

	return s.freshFileResult(n, false) == "array"
}

func (s *script) listingChain(n *jsNode) bool {
	for depth := 0; n != nil && depth < 12 && s.step(); depth++ {
		if s.freshListingReceiver(n) {
			return true
		}

		if n.Kind != "call_expression" {
			return false
		}

		fn := n.Child("function")
		if !directMember(n, fn) || s.freshMethodChanged("constructor") {
			return false
		}

		method := s.memberName(fn)
		switch method {
		case "map", "filter", "slice":
		default:
			return false
		}

		if s.freshMethodChanged(method) {
			return false
		}

		n = fn.Child("object")
	}

	return false
}

func (s *script) privateListing(n *jsNode) bool {
	sc := s.owner(n)
	found := false

	for _, ref := range s.recordReferences(sc.boundary)[callbackBinding{sc, s.text(n)}] {
		if !s.step() || ref.parent == nil {
			return false
		}

		if ref.node == n {
			found = !ref.deferred || s.traversal(n, ref.parent, ref.outer) != ""
			continue
		}

		if ref.parent.Kind != "variable_declarator" || ref.parent.Child("name") != ref.node || s.varNodes[ref.parent] || s.exportedReceiver(ref.parent) {
			return false
		}
	}

	return found
}
