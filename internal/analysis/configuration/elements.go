package configuration

func elementType(kind string) string {
	switch kind {
	case "dirents":
		return "dirent"
	case "strings":
		return "string"
	}

	return ""
}

func callbackElement(element, method string) string {
	switch method {
	case "sort", "reduce", "reduceRight":
		return ""
	}

	return element
}

func (f *frame) bindElement(fn *jsNode, kind string) {
	if kind != "string" && kind != "dirent" {
		return
	}

	// The third argument exposes the source array. A callback can change
	// subsequent elements through it or through a function's arguments.
	if !isolatedArrow(fn) {
		return
	}

	p := fn.Child("parameter")
	if p == nil {
		p = firstJS(fn.Child("parameters"))
	}

	if p == nil || p.Child("value") != nil {
		return
	}

	id, _ := parameterDefault(p)
	if id == nil || id.Kind != "identifier" {
		return
	}

	sc := f.s.owner(id)
	if sc == nil {
		return
	}

	f.elements = map[callbackBinding]string{{sc, f.s.text(id)}: kind}
	if sc.values[f.s.text(id)] != p {
		return
	}

	if f.paramTypes == nil {
		f.paramTypes = map[*jsNode]string{}
	}

	f.paramTypes[p] = kind

	if params := jsArgs(fn.Child("parameters")); len(params) == 2 && params[1].Kind == "required_parameter" && params[1].Child("value") == nil {
		idx := params[1].Child("pattern")
		if idx != nil && idx.Kind == "identifier" && sc.values[f.s.text(idx)] == params[1] {
			f.paramTypes[params[1]] = "number"
		}
	}
}

// An array held by another binding can have been mutated between its
// creation and traversal. Keep only the array type after such an escape.
func (s *script) immediateCollection(n *jsNode) bool {
	for n != nil && s.step() {
		switch n.Kind {
		case "parenthesized_expression", "as_expression", "non_null_expression":
			n = firstJS(n)
		case "call_expression":
			return true
		case "await_expression":
			for _, child := range n.Children {
				if child.Kind != "await" && child.Kind != "comment" {
					return child.Kind == "call_expression"
				}
			}

			return false
		default:
			return false
		}
	}

	return false
}

func (f *frame) bindIteration(n *jsNode) {
	lhs, rhs := n.Child("left"), n.Child("right")
	if n.IteratesKeys() || lhs == nil || lhs.Kind != "identifier" {
		return
	}

	kind := elementType(f.valueType(rhs))
	if kind == "" {
		kind = f.mappedElement(rhs)
	}

	if kind == "" && f.stringAccumulator(n, rhs) {
		kind = "string"
	} else if kind != "" && !f.s.immediateCollection(rhs) && f.s.unsharedInitializer(rhs) == nil && !f.s.localIteration(n, rhs) {
		f.cause(rhs, "collection_escape")
		return
	}

	sc := f.s.owner(lhs)
	if kind == "" || sc == nil || sc != f.s.scopes[n] || len(sc.changed[f.s.text(lhs)]) > 0 {
		return
	}

	for _, child := range n.Children {
		if child.Kind == "let" || child.Kind == "const" {
			if f.elements == nil {
				f.elements = map[callbackBinding]string{}
			}

			f.elements[callbackBinding{sc, f.s.text(lhs)}] = kind

			return
		}
	}
}

// Repeated reads must all be non-escaping traversals. Never
// accept a stored promise: a separate await could already have mutated it.
func (s *script) unsharedInitializer(n *jsNode) *jsNode {
	if s.indirectBindings || n == nil || n.Kind != "identifier" {
		return nil
	}

	sc := s.owner(n)

	key := s.text(n)
	if sc == nil || sc.boundary != s.scopes[n].boundary || len(sc.changed[key]) != 0 {
		return nil
	}

	uses := s.uses[callbackBinding{sc, key}]
	if uses.count != 1 && (!s.readOnlyTraversals(uses) || s.builtinType(n) != "strings") {
		return nil
	}

	v := sc.values[key]
	if v == nil || v.End > n.Start {
		return nil
	}

	if v.Kind == "binary_expression" && s.text(v.Child("operator")) == "??" {
		v = v.Child("left")
	}

	if !s.immediateCollection(v) {
		return nil
	}

	return v
}

func (f *frame) mappedElement(rhs *jsNode) string {
	s := f.s

	n := rhs
	if n.Kind == "identifier" {
		n = s.unsharedInitializer(n)
	}

	if n == nil || n.Kind != "call_expression" || s.freshMethodChanged("constructor") {
		return ""
	}

	fn := n.Child("function")
	if !directMember(n, fn) {
		return ""
	}

	if s.text(fn.Child("property")) == "sort" {
		if s.freshMethodChanged("sort") {
			return ""
		}

		n = fn.Child("object")
		if n == nil || n.Kind != "call_expression" {
			return ""
		}

		fn = n.Child("function")
	}

	if !directMember(n, fn) || s.text(fn.Child("property")) != "map" {
		return ""
	}

	obj := fn.Child("object")
	if obj == nil || !f.standardMapSource(obj) {
		return ""
	}

	kind := "string"
	if obj.Kind != "array" {
		kind = stringOrHole
	} else if !denseLiteral(obj) {
		return ""
	}

	args := jsArgs(n.Child("arguments"))
	if len(args) == 0 || !isolatedArrow(args[0]) {
		return ""
	}

	for _, c := range args[0].Children {
		if c.Kind == "async" {
			return ""
		}
	}

	if s.builtinType(args[0].Child("body")) != "string" {
		return ""
	}

	return kind
}

type collectionUses struct {
	count   int
	escapes bool
	methods []string
}

func (s *script) countUse(n, parent, outer *jsNode) {
	if n.Field == "name" && n.Kind != "shorthand_property_identifier" {
		return
	}

	owner := s.owner(n)
	if owner == nil {
		return
	}

	if s.uses == nil {
		s.uses = map[callbackBinding]collectionUses{}
	}

	key := callbackBinding{owner, s.text(n)}
	uses := s.uses[key]

	uses.count++
	if !uses.escapes {
		method := s.traversal(n, parent, outer)
		if method == "" || s.scopes[n].boundary != owner.boundary {
			uses.escapes = true
			uses.methods = nil
		} else {
			uses.methods = append(uses.methods, method)
		}
	}

	s.uses[key] = uses
}

// Only callbacks without access to the array parameter can preserve an
// element proof across multiple traversals. A captured alias also escapes.
func (s *script) traversal(n, parent, outer *jsNode) string {
	if parent == nil || outer == nil || parent.Kind != "member_expression" || parent.Child("object") != n || outer.Kind != "call_expression" || outer.Child("function") != parent {
		return ""
	}

	method := s.text(parent.Child("property"))
	switch method {
	case "find", "some", "every", "filter", "map", "forEach":
	default:
		return ""
	}

	args := jsArgs(outer.Child("arguments"))
	if len(args) != 1 || !isolatedArrow(args[0]) {
		return ""
	}

	return method
}

func isolatedArrow(fn *jsNode) bool {
	if fn.Kind != "arrow_function" {
		return false
	}

	params := jsArgs(fn.Child("parameters"))
	if len(params) > 2 {
		return false
	}

	for _, p := range params {
		if p.Kind == "rest_pattern" || p.Child("pattern") != nil && p.Child("pattern").Kind == "rest_pattern" {
			return false
		}
	}

	return true
}

func (s *script) readOnlyTraversals(uses collectionUses) bool {
	if uses.escapes || uses.count == 0 || s.freshMethodChanged("constructor") {
		return false
	}

	for _, method := range uses.methods {
		if !s.step() || s.freshMethodChanged(method) {
			return false
		}
	}

	return true
}

// A return after traversal exposes the collection only after the loop
// finishes. Reject captures, aliases, compound writes and additional reads.
func (s *script) localIteration(loop, use *jsNode) bool {
	if use.Kind != "identifier" || s.indirectBindings {
		return false
	}

	sc := s.owner(use)
	if sc == nil || sc.boundary != s.scopes[use].boundary {
		return false
	}

	name := s.text(use)
	value := sc.values[name]

	var write *jsNode

	if writes := sc.changed[name]; len(writes) > 0 {
		if value != nil || len(writes) != 1 {
			return false
		}

		write = writes[0]
		if write.Kind != "assignment_expression" || write.End > loop.Start {
			return false
		}

		value = write.Child("right")
	}

	if value == nil || value.End > loop.Start || !s.immediateCollection(value) {
		return false
	}

	seen := false

	for _, ref := range s.recordReferences(sc.boundary)[callbackBinding{sc, name}] {
		if !s.step() || ref.parent == nil {
			return false
		}

		switch {
		case ref.node == use:
			seen = true
		case ref.parent.Kind == "variable_declarator" && ref.parent.Child("name") == ref.node:
		case ref.parent == write && write.Child("left") == ref.node && ref.outer != nil && ref.outer.Kind == "expression_statement":
		case ref.parent.Kind == "return_statement" && ref.node.Start > loop.End && !ref.deferred:
		default:
			return false
		}
	}

	return seen
}

func denseLiteral(obj *jsNode) bool {
	expect := true

	for _, c := range obj.Children {
		switch c.Kind {
		case "[", "]", "comment":
			continue
		case ",":
			if expect {
				return false
			}

			expect = true
		default:
			expect = false
		}
	}

	return true
}

// Check the complete lifetime of a dense local array, including writes
// inside loops. No claim is made about the number of elements inserted.
func (f *frame) stringAccumulator(loop, n *jsNode) bool {
	s := f.s
	if n == nil || n.Kind != "identifier" || s.indirectBindings || s.sharedMutations().prototype {
		return false
	}

	sc := s.owner(n)
	if sc == nil || sc.boundary != s.scopes[n].boundary || len(sc.changed[s.text(n)]) > 0 {
		return false
	}

	init := sc.values[s.text(n)]
	if init == nil || init.Kind != "array" || init.End > n.Start || !denseLiteral(init) {
		return false
	}

	for _, item := range jsArgs(init) {
		if !s.step() || s.builtinType(item) != "string" {
			return false
		}
	}

	found := false

	for _, ref := range s.recordReferences(sc.boundary)[callbackBinding{sc, s.text(n)}] {
		if !s.step() || ref.parent == nil {
			return false
		}

		if ref.parent == loop && ref.node == n {
			found = true
			continue
		}

		if ref.parent.Kind == "variable_declarator" && ref.parent.Child("name") == ref.node && !s.varNodes[ref.parent] && !s.exportedReceiver(ref.parent) {
			continue
		}

		if !s.stringInsertion(ref) {
			return false
		}
	}

	return found
}

func (s *script) stringInsertion(r recordUse) bool {
	if r.outer == nil || r.outer.Kind != "call_expression" || r.outer.Child("function") != r.parent || !directMember(r.outer, r.parent) || r.parent.Child("object") != r.node {
		return false
	}

	method := s.memberName(r.parent)
	if method != "push" && method != "unshift" || s.methodChanged(r.node, "array", method) {
		return false
	}

	for _, arg := range jsArgs(r.outer.Child("arguments")) {
		if !s.step() || s.builtinType(arg) != "string" {
			return false
		}
	}

	return true
}
