package configuration

// A missing slot in a mapped array yields undefined during iteration. Calling
// a member on it throws before dispatch. It must not be forwarded to another
// function as a proven string.
const stringOrHole = "string_or_hole"

// A chain derived from a proven record property can allocate new arrays.
// Never grant that proof to arbitrary methods called filter, map or slice.
func (f *frame) derivedArray(n *jsNode) bool {
	s := f.s
	if n == nil || f.instance != nil && f.instance.module != s {
		return false
	}

	if n.Kind == "identifier" {
		sc := s.owner(n)
		if sc == nil || len(sc.changed[s.text(n)]) > 0 {
			return false
		}

		v := sc.values[s.text(n)]
		if v == nil || v.Kind != "call_expression" || v.End > n.Start || !f.recordTransform(v) {
			return false
		}

		return s.unaliasedArray(n, sc)
	}

	return f.recordTransform(n)
}

func (f *frame) recordTransform(n *jsNode) bool {
	s := f.s
	for depth := 0; depth < 12 && n != nil && n.Kind == "call_expression"; depth++ {
		if !s.step() {
			return false
		}

		fn := n.Child("function")
		if !directMember(n, fn) {
			return false
		}

		method := s.text(fn.Child("property"))
		switch method {
		case "slice":
		case "filter", "map":
			args := jsArgs(n.Child("arguments"))
			if len(args) != 1 || !isolatedArrow(args[0]) {
				return false
			}
		default:
			return false
		}

		if s.freshMethodChanged(method) || s.freshMethodChanged("constructor") {
			return false
		}

		n = fn.Child("object")
		if f.recordArray(n) {
			return true
		}
	}

	return false
}

// Only non-escaping traversals may precede the observation. Nested captures
// are included even when their source text follows the use.
func (s *script) unaliasedArray(n *jsNode, sc *scope) bool {
	return s.privateArray(n, sc, false)
}

// A transfer can cross an await. Even uses after the call can then expose
// the array before the callee reads it. Loops likewise require all uses.
func (s *script) privateArray(n *jsNode, sc *scope, transfer bool) bool {
	refs := s.recordReferences(sc.boundary)[callbackBinding{sc, s.text(n)}]
	found := false

	for _, ref := range refs {
		if ref.node == n {
			found = true
			transfer = transfer || ref.deferred

			break
		}
	}

	if !found || s.indirectBindings || s.scopes[n].boundary != sc.boundary {
		return false
	}

	for _, ref := range refs {
		if !s.step() {
			return false
		}

		if ref.node == n || !transfer && !ref.deferred && (ref.node.Start > n.End || ref.terminal != nil && ref.terminal.End <= n.Start) {
			continue
		}

		if ref.parent != nil && ref.parent.Kind == "required_parameter" && ref.parent.Child("pattern") == ref.node {
			continue
		}

		if ref.parent != nil && ref.parent.Kind == "variable_declarator" && ref.parent.Child("name") == ref.node {
			if s.varNodes[ref.parent] {
				return false
			}

			continue
		}

		method := s.traversal(ref.node, ref.parent, ref.outer)
		if method == "" || s.freshMethodChanged(method) {
			return false
		}
	}

	return true
}

// Follow successful string method calls from a loop binding. Element types
// are activation-local, and must never be written to the script-wide cache.
func (f *frame) stringChain(n *jsNode, depth int) string {
	if n == nil || depth >= 12 || !f.s.step() {
		return ""
	}

	if n.Kind == "identifier" {
		switch f.parameterType(n) {
		case "string", stringOrHole:
			return "string"
		}

		return ""
	}

	if n.Kind != "call_expression" {
		return ""
	}

	fn := n.Child("function")
	if !directMember(n, fn) {
		return ""
	}

	obj := fn.Child("object")

	method := f.s.text(fn.Child("property"))
	if !standardMethod("string", method) || f.s.methodChanged(obj, "string", method) || f.stringChain(obj, depth+1) != "string" {
		return ""
	}

	if method == "split" || method == "replace" || method == "replaceAll" {
		pattern := firstJS(n.Child("arguments"))
		if pattern != nil && f.s.builtinType(pattern) != "string" {
			return ""
		}
	}

	return builtinMethodType("string", method)
}

func (f *frame) standardMapSource(obj *jsNode) bool {
	s := f.s
	if s.indirectBindings || s.methodChanged(obj, "array", "map") || s.overridden(obj, "constructor") || s.freshMethodChanged("sort") {
		return false
	}

	if len(s.propertyWrites[mutationIdentity{symbol: "prototype:array"}]) > 0 || len(s.propertyWrites[mutationIdentity{symbol: "prototype:object"}]) > 0 {
		return false
	}

	return f.isolatedArraySource(obj)
}

// A string separator gives an array of strings. A regexp separator can
// insert unmatched capture groups, and a custom separator can return anything.
func (f *frame) splitStrings(n *jsNode) bool {
	if n == nil {
		return false
	}

	s := f.s
	if n.Kind == "identifier" {
		sc := s.owner(n)
		if sc == nil || s.scopes[n].boundary != sc.boundary || len(sc.changed[s.text(n)]) > 0 {
			return false
		}

		init := sc.values[s.text(n)]
		if init == nil || init.Kind != "call_expression" || init.End > n.Start || !f.splitResult(init) {
			return false
		}

		return s.onlyStringReads(n, sc)
	}

	return n.Kind == "call_expression" && f.splitResult(n)
}

func (f *frame) splitResult(n *jsNode) bool {
	s := f.s

	fn := n.Child("function")
	if !directMember(n, fn) {
		return false
	}

	if s.text(fn.Child("property")) == "filter" {
		args := jsArgs(n.Child("arguments"))
		if len(args) != 1 || s.builtinGlobal(args[0]) != "Boolean" || s.freshMethodChanged("constructor") || s.freshMethodChanged("filter") {
			return false
		}

		n = fn.Child("object")
		if n == nil || n.Kind != "call_expression" {
			return false
		}

		fn = n.Child("function")
	}

	if !directMember(n, fn) || s.text(fn.Child("property")) != "split" {
		return false
	}

	pattern := firstJS(n.Child("arguments"))
	if pattern != nil && s.builtinType(pattern) != "string" {
		return false
	}

	return s.builtinType(n) == "array" || f.stringChain(n, 0) == "array"
}

func (s *script) onlyStringReads(n *jsNode, sc *scope) bool {
	if s.indirectBindings {
		return false
	}

	refs := s.recordReferences(sc.boundary)[callbackBinding{sc, s.text(n)}]
	for _, ref := range refs {
		if !s.step() || ref.parent == nil {
			return false
		}

		p := ref.parent
		if p.Kind == "variable_declarator" && p.Child("name") == ref.node && !s.varNodes[p] && !s.exportedReceiver(p) {
			continue
		}

		if p.Kind == "member_expression" && s.text(p.Child("property")) == "length" && ref.outer != nil && (ref.outer.Kind == "binary_expression" || ref.outer.Kind == "arguments" || ref.outer.Kind == "parenthesized_expression" && ref.call != nil && ref.call.Kind == "if_statement") {
			continue
		}

		if p.Kind == "subscript_expression" && p.Child("object") == ref.node && ref.outer != nil && (ref.outer.Kind == "arguments" || ref.outer.Kind == "variable_declarator" && ref.outer.Child("value") == p) {
			continue
		}

		if s.readSlice(ref) {
			continue
		}

		method := s.traversal(ref.node, p, ref.outer)
		if method == "" || s.freshMethodChanged(method) {
			return false
		}
	}

	return len(refs) > 0
}

func directMember(call, fn *jsNode) bool {
	if fn == nil || fn.Kind != "member_expression" || fn.Invalid || call.Invalid {
		return false
	}

	for _, n := range []*jsNode{fn, call} {
		for _, child := range n.Children {
			if child.Kind == "optional_chain" || child.Kind == "?." {
				return false
			}
		}
	}

	return true
}

// Keep the projection in the call summary key. An arbitrary array argument
// must not inherit the stronger isolation proof from another call.
const projectedArgument = "projected_array"

// A known array type alone says nothing about an own map or constructor.
// Carry isolation across calls only if the binding remains private at each hop.
func (f *frame) isolatedArraySource(n *jsNode) bool {
	if n.Kind == "array" {
		return true
	}

	if n.Kind == "identifier" {
		sc := f.s.owner(n)
		if sc == nil || len(sc.changed[f.s.text(n)]) > 0 {
			return false
		}

		v := sc.values[f.s.text(n)]
		if v != nil && v.Kind == "array" && v.End <= n.Start {
			return f.s.unaliasedArray(n, sc)
		}
	}

	return f.isolatedReceiver(n)
}

func (f *frame) transferableArray(actual []*jsNode, i int) bool {
	n := actual[i]
	if !f.isolatedArraySource(n) || f.s.sharedMutations().prototype {
		return false
	}
	// A later argument can assign a method or keep an alias before dispatch.
	// Check all argument references, including those after a spread.
	site := f.x.site
	if site == nil || site.Kind != "call_expression" || f.s.indirectBindings {
		return false
	}

	args := jsArgs(site.Child("arguments"))
	if i >= len(args) || args[i] != n {
		return false
	}

	if n.Kind == "identifier" {
		sc := f.s.owner(n)
		return sc != nil && f.s.privateArray(n, sc, true)
	}

	if n.Kind != "member_expression" {
		// Literals and supported transforms produce fresh arrays.
		return n.Kind == "array" || n.Kind == "call_expression"
	}

	// The callee may suspend before reading the property. Check the
	// whole lifetime of its owning record, even for the last argument.
	nested := ""

	for n.Kind == "member_expression" {
		obj := n.Child("object")
		if obj == nil {
			return false
		}

		if obj.Kind == "member_expression" {
			nested = f.s.key(obj.Child("property"))
		}

		n = obj
	}

	sc := f.s.owner(n)
	if n.Kind != "identifier" || sc == nil {
		return false
	}

	init := sc.values[f.s.text(n)]
	if init == nil {
		init = f.s.records[callbackBinding{sc, f.s.text(n)}].value
	}

	return init != nil && f.s.isolatedRecord(n, sc, init, false, nested)
}

func (f *frame) isolatedReceiver(n *jsNode) bool {
	if f.parameterType(n) == projectedArgument {
		sc := f.s.owner(n)
		return sc != nil && len(sc.changed[f.s.text(n)]) == 0 && (f.s.unaliasedArray(n, sc) || f.s.arrayBorrow(n, 0))
	}

	return f.recordArray(n) || f.derivedArray(n) || f.splitStrings(n)
}

func (s *script) readSlice(ref recordUse) bool {
	p := ref.parent
	return p.Kind == "member_expression" && p.Child("object") == ref.node && s.memberName(p) == "slice" && ref.outer != nil && ref.outer.Kind == "call_expression" && ref.outer.Child("function") == p && !s.freshMethodChanged("slice") && !s.freshMethodChanged("constructor")
}
