package configuration

// Follow a property of a fresh record across await and object destructuring.
// Never infer a collection from the declared result type of a method.
type recordBinding struct {
	value *jsNode
	key   string
}

func (s *script) indexRecord(n *jsNode, sc *scope) {
	pattern := n.Child("name")
	if pattern == nil || pattern.Kind != "object_pattern" {
		return
	}

	members := jsArgs(pattern)
	seen := map[string]bool{}

	for _, member := range members {
		key := member
		switch member.Kind {
		case "pair_pattern":
			key = member.Child("key")
		case "shorthand_property_identifier_pattern":
		default:
			return
		}

		if key == nil || key.Kind == "computed_property_name" || seen[s.key(key)] {
			return
		}

		seen[s.key(key)] = true
	}

	for _, member := range members {
		id, key := member, member
		if member.Kind == "pair_pattern" {
			id, key = member.Child("value"), member.Child("key")
		}

		if id == nil || key == nil || id.Kind != "shorthand_property_identifier_pattern" && id.Kind != "identifier" || key.Kind == "computed_property_name" {
			continue
		}

		if s.records == nil {
			s.records = map[callbackBinding]recordBinding{}
		}

		s.records[callbackBinding{sc, s.text(id)}] = recordBinding{n.Child("value"), s.key(key)}
	}
}

func (f *frame) recordArray(n *jsNode) bool {
	if n == nil || n.Kind != "member_expression" || f.instance != nil && f.instance.module != f.s {
		return false
	}

	obj := n.Child("object")
	if obj == nil || obj.Kind != "identifier" && obj.Kind != "member_expression" {
		return false
	}

	s := f.s

	// A parameter may have a different allocation at each call site.
	if owner := s.owner(obj); obj.Kind == "identifier" && owner != nil && owner.boundary == f.function {
		if param := owner.values[s.text(obj)]; param != nil && param.Kind == "required_parameter" {
			return f.parameterArray(obj, owner, param, s.text(n.Child("property")))
		}
	}

	key := [2]*jsNode{nil, n}
	if f.instance != nil {
		key[0] = f.instance.body
	}

	if result, ok := s.projectedArrays[key]; ok {
		return result
	}

	if s.projectedArrays == nil {
		s.projectedArrays = map[[2]*jsNode]bool{}
	}

	result := f.arrayProjection(obj, []string{s.text(n.Child("property"))}, 0)
	s.projectedArrays[key] = result

	return result
}

func (f *frame) arrayProjection(n *jsNode, keys []string, depth int) bool {
	s := f.s
	if n == nil || n.Invalid || depth > 14 || !s.step() {
		return false
	}

	if len(keys) == 0 {
		return n.Kind == "array"
	}

	switch n.Kind {
	case "parenthesized_expression":
		return f.arrayProjection(firstJS(n), keys, depth+1)
	case "member_expression":
		return f.arrayProjection(n.Child("object"), append([]string{s.text(n.Child("property"))}, keys...), depth+1)
	case "identifier", "shorthand_property_identifier":
		owner := s.owner(n)

		name := s.text(n)
		if owner == nil || len(owner.changed[name]) != 0 {
			return false
		}

		nested := ""
		if len(keys) > 1 {
			nested = keys[0]
		}

		v := owner.values[name]
		if b, ok := s.records[callbackBinding{owner, name}]; ok && v == nil {
			keys = append([]string{b.key}, keys...)
			v = b.value
		}

		if v == nil || (v.Kind != "object" && v.Kind != "await_expression") || v.End > n.Start || !s.isolatedRecord(n, owner, v, depth == 0, nested) {
			return false
		}

		return f.arrayProjection(v, keys, depth+1)
	case "object":
		return f.literalProjection(n, keys[0], keys[1:], depth)
	case "await_expression":
		for _, c := range n.Children {
			if c.Kind == "parenthesized_expression" {
				return f.arrayProjection(c, keys, depth+1)
			}

			if c.Kind == "call_expression" {
				return f.methodProjection(c, keys, depth+1)
			}
		}
	}

	return false
}

func (f *frame) methodProjection(call *jsNode, keys []string, depth int) bool {
	s := f.s

	fn := call.Child("function")
	if f.instance == nil || fn == nil || s.text(fn.Child("object")) != "this" {
		return false
	}

	name := s.text(fn.Child("property"))
	if name == "" || s.freshMethodChanged(name) || s.mutations["then"] || s.mutations["prototype:then"] {
		return false
	}

	method := f.uniqueMethod(name)
	if method == nil {
		return false
	}

	if len(keys) == 0 || len(keys) > 14 {
		return false
	}

	query := projectionKey{method: method, instance: f.instance.body, count: len(keys)}
	copy(query.path[:], keys)

	if s.methodArrays[query] {
		return true
	}

	if !f.allReturnArrays(method, keys, depth) {
		return false
	}

	if s.methodArrays == nil {
		s.methodArrays = map[projectionKey]bool{}
	}

	s.methodArrays[query] = true

	return true
}

type projectionKey struct {
	method, instance *jsNode
	count            int
	path             [14]string
}

func (f *frame) allReturnArrays(method *jsNode, keys []string, depth int) bool {
	s := f.s

	body := method.Child("body")
	if body == nil || !terminalStatement(body) {
		return false
	}

	found := false

	stack := []*jsNode{body}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if !s.step() || n.Invalid {
			return false
		}

		switch n.Kind {
		case "function_declaration", "function_expression", "arrow_function", "method_definition", "class_declaration":
			continue
		case "try_statement":
			if n.Child("finalizer") != nil {
				return false
			}

			stack = append(stack, n.Children...)
		case "return_statement":
			a := jsArgs(n)
			if len(a) != 2 || !f.arrayProjection(a[1], keys, depth+1) {
				return false
			}

			found = true
		default:
			stack = append(stack, n.Children...)
		}
	}

	return found
}

// A local record may be observed through a field's length or a standard
// method, but a write, escape or alias invalidates the proof.
func (s *script) isolatedRecord(use *jsNode, sc *scope, init *jsNode, top bool, nested string) bool {
	if s.indirectBindings || s.scopes[use].boundary != sc.boundary {
		return false
	}

	name := s.text(use)
	// Later statements cannot affect a direct read on a straight-line path.
	// Captured reads, loops and records escaping through a return need the
	// whole lifetime, including writes appearing after the read.
	direct := top && use.Kind == "identifier" && s.scopes[use].boundary == sc.boundary && (init.Kind == "await_expression" || init.Kind == "required_parameter")

	refs := s.recordReferences(sc.boundary)[callbackBinding{sc, name}]
	if len(refs) == 0 {
		return false
	}

	found := false

	for _, ref := range refs {
		if ref.node == use {
			found = true
			direct = direct && !ref.deferred

			break
		}
	}

	if !found {
		return false
	}

	for _, ref := range refs {
		if !s.step() {
			return false
		}

		if ref.node == use || ref.node == init.Child("pattern") {
			continue
		}
		// A non-throwing exit from an earlier branch cannot reach this read.
		// A try block or deferred callback is never skipped by source order.
		if direct && !ref.deferred && (ref.node.Start > use.End || ref.terminal != nil && ref.terminal.End <= use.Start) {
			continue
		}

		// Only the leaf is known to be an array. A property such as
		// length on an intermediate record can itself be reassigned or escape.
		if nested != "" && ref.parent != nil && ref.parent.Kind == "member_expression" && s.key(ref.parent.Child("property")) == nested {
			return false
		}

		if !s.recordObservation(ref.node, ref.parent, ref.outer, ref.call) {
			return false
		}
	}

	return true
}

type recordUse struct {
	node, parent, outer, call *jsNode
	deferred                  bool
	terminal                  *jsNode
}

// Index the lexical region once, including nested closures. Their writes
// can reach a read regardless of source order.
func (s *script) recordReferences(boundary *jsNode) map[callbackBinding][]recordUse {
	if s.recordUses == nil {
		s.recordUses = map[*jsNode]map[callbackBinding][]recordUse{}
	}

	if refs, ok := s.recordUses[boundary]; ok {
		return refs
	}

	refs := map[callbackBinding][]recordUse{}

	var walk func(*jsNode, *jsNode, *jsNode, *jsNode, bool, *jsNode) bool

	walk = func(n, parent, outer, call *jsNode, deferred bool, terminal *jsNode) bool {
		if n == nil || !s.step() {
			return false
		}

		switch n.Kind {
		case "for_statement", "for_in_statement", "while_statement", "do_statement", "try_statement", "class", "class_declaration", "generator_function", "generator_function_declaration":
			deferred = true
		case "return_statement", "throw_statement":
			terminal = n
		case "identifier", "shorthand_property_identifier":
			if owner := s.owner(n); owner != nil && owner.boundary == boundary {
				key := callbackBinding{owner, s.text(n)}
				refs[key] = append(refs[key], recordUse{n, parent, outer, call, deferred || s.scopes[n].boundary != boundary, terminal})
			}
		}

		for _, c := range n.Children {
			if !walk(c, n, parent, outer, deferred, terminal) {
				return false
			}
		}

		return true
	}
	if !walk(boundary, nil, nil, nil, false, nil) {
		refs = nil
	}

	s.recordUses[boundary] = refs

	return refs
}

// A record created here cannot share identity with another literal.
// Unknown writes and prototype replacements still invalidate dispatch.
func (s *script) freshMethodChanged(method string) bool {
	s.indexMutations()

	if method == "constructor" && s.changedProperty(mutationIdentity{symbol: "builtin:Array"}, "species") {
		return true
	}

	return s.mutations[method] || s.mutations["*"] || s.mutations["prototype:"+method] || s.mutations["prototype:*"]
}

func (f *frame) literalProjection(n *jsNode, keyName string, rest []string, depth int) bool {
	s := f.s

	var value *jsNode

	for _, field := range jsArgs(n) {
		key, v := field, field
		if field.Kind == "pair" {
			key, v = field.Child("key"), field.Child("value")
		} else if field.Kind != "shorthand_property_identifier" {
			return false
		}

		if key == nil || key.Kind == "computed_property_name" || !s.step() {
			return false
		}

		fieldName := s.key(key)
		if fieldName == "" || fieldName == "then" || fieldName == "__proto__" {
			return false
		}

		if fieldName == keyName {
			if value != nil {
				return false
			}

			value = v
		}
	}

	return f.arrayProjection(value, rest, depth+1)
}

func (f *frame) uniqueMethod(name string) *jsNode {
	s := f.s

	var method *jsNode

	for _, m := range f.instance.body.Children {
		if !s.step() {
			return nil
		}

		key := m.Child("name")
		if key == nil {
			key = m.Child("property")
		}

		if key != nil && key.Kind == "computed_property_name" {
			return nil
		}

		if s.key(key) == name && !staticMethod(m) {
			if method != nil || m.Kind != "method_definition" {
				return nil
			}

			for _, child := range m.Children {
				switch child.Kind {
				case "*", "get", "set", "decorator":
					return nil
				}
			}

			method = m
		}
	}

	return method
}

func (s *script) recordObservation(n, parent, outer, call *jsNode) bool {
	if parent != nil && parent.Kind == "variable_declarator" && parent.Child("name") == n {
		return true
	}

	if parent == nil || parent.Kind != "member_expression" || parent.Child("object") != n || outer == nil {
		return false
	}

	if outer.Kind == "assignment_expression" && outer.Child("left") == parent && call != nil && call.Kind == "expression_statement" {
		return s.arrayReplacement(parent, outer.Child("right"))
	}

	if outer.Kind != "member_expression" || outer.Child("object") != parent {
		return false
	}

	op := s.text(outer.Child("property"))

	if op == "length" {
		return true
	}

	if call == nil || call.Kind != "call_expression" || call.Child("function") != outer || s.freshMethodChanged(op) {
		return false
	}

	return op == "push" || s.traversal(parent, outer, call) != "" && !s.freshMethodChanged("constructor")
}

// Project only across a direct call on the same instance. Neither a
// callback nor a method dispatched through another object proves identity.
func (f *frame) parameterArray(obj *jsNode, owner *scope, param *jsNode, key string) bool {
	if f.function == nil || f.function.Kind != "method_definition" || f.caller == nil || f.s != f.caller.s || !f.selfCall || param.Child("value") != nil || len(owner.changed[f.s.text(obj)]) != 0 {
		return false
	}

	arg := f.argumentOrigin(owner, obj)
	if arg == nil || arg.Kind != "identifier" || !f.s.isolatedRecord(obj, owner, param, true, "") {
		return false
	}

	return f.caller.arrayProjection(arg, []string{key}, 1)
}

// A fresh array stays an array after replacing it with its own map or
// filter result, provided no callback or enclosing expression can alias it.
func (s *script) arrayReplacement(lhs, rhs *jsNode) bool {
	if rhs == nil || rhs.Kind != "call_expression" || s.freshMethodChanged("constructor") {
		return false
	}

	fn := rhs.Child("function")
	if fn == nil || fn.Kind != "member_expression" {
		return false
	}

	receiver := fn.Child("object")
	if receiver == nil || receiver.Kind != "member_expression" || s.text(receiver.Child("property")) != s.text(lhs.Child("property")) {
		return false
	}

	a, b := lhs.Child("object"), receiver.Child("object")
	if a == nil || b == nil || b.Kind != "identifier" || s.text(a) != s.text(b) || s.owner(a) != s.owner(b) {
		return false
	}

	method := s.traversal(receiver, fn, rhs)

	return (method == "map" || method == "filter") && !s.freshMethodChanged(method)
}
