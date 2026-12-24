package configuration

// The field declaration identifies the allocation site, not a TypeScript
// annotation. A dictionary's keys and its element arrays are distinct heaps.
type fieldInventory struct {
	uses   map[*jsNode]mutationIdentity
	arrays map[*jsNode]bool
}

type fieldProof struct {
	methods      map[string]bool
	s            *script
	body, init   *jsNode
	name         string
	dictionary   bool
	elements     bool
	roots, items []*jsNode
}

func (s *script) indexDeclaration(n *jsNode, sc *scope) {
	if n.Kind != "class_declaration" && n.Kind != "function_declaration" {
		return
	}

	sc.values[s.text(n.Child("name"))] = n
	if n.Kind != "class_declaration" {
		return
	}

	body := n.Child("body")
	if body == nil {
		return
	}

	for _, child := range n.Children {
		if child.Kind == "class_heritage" || child.Kind == "decorator" {
			return
		}
	}

	for _, member := range body.Children {
		if member.Kind == "method_definition" && !staticMethod(member) {
			if s.classMethods == nil {
				s.classMethods = map[*jsNode]*jsNode{}
			}

			s.classMethods[member] = body
			s.classMethods[body] = n
		}
	}
}

func (s *script) fieldIdentity(n *jsNode) mutationIdentity {
	root := fieldExpr(n.Child("object"))
	if root == nil {
		return mutationIdentity{}
	}

	if root.Kind != "this" {
		if obj := fieldExpr(root.Child("object")); obj == nil || obj.Kind != "this" {
			return mutationIdentity{}
		}
	}

	sc := s.scopes[n]
	if sc == nil {
		return mutationIdentity{}
	}

	body := s.classMethods[sc.boundary]
	if body == nil {
		return mutationIdentity{}
	}

	return s.fieldsFor(body).uses[n]
}

func (s *script) fieldsFor(body *jsNode) *fieldInventory {
	if s.instanceFields == nil {
		s.instanceFields = map[*jsNode]*fieldInventory{}
	}

	if cached := s.instanceFields[body]; cached != nil {
		return cached
	}

	result := &fieldInventory{uses: map[*jsNode]mutationIdentity{}, arrays: map[*jsNode]bool{}}
	s.instanceFields[body] = result

	var methods map[string]bool

	for _, field := range body.Children {
		if field.Kind != "public_field_definition" && field.Kind != "field_definition" || staticMethod(field) {
			continue
		}

		init := fieldExpr(field.Child("value"))
		if init == nil || init.Kind != "array" && !s.nullDictionary(init) {
			continue
		}

		name := field.Child("name")
		if name == nil {
			name = field.Child("property")
		}

		if name == nil || name.Kind == "computed_property_name" {
			continue
		}

		if methods == nil {
			methods = s.localMethods(body)
			if !s.localAllocations(body, methods) {
				return result
			}
		}

		if !s.uniqueField(body, s.key(name)) {
			continue
		}

		p := fieldProof{methods: methods, s: s, body: body, init: init, name: s.key(name), dictionary: init.Kind != "array"}
		if p.inspect(s.root, nil, nil, nil) {
			p.publish(result)
		}
	}

	return result
}

func (s *script) nullDictionary(n *jsNode) bool {
	if n.Kind != "call_expression" {
		return false
	}

	fn := n.Child("function")
	if fn == nil || fn.Kind != "member_expression" || s.memberName(fn) != "create" {
		return false
	}

	obj := fn.Child("object")
	if obj == nil || obj.Kind != "identifier" || s.text(obj) != "Object" || s.owner(obj) != nil {
		return false
	}

	args := jsArgs(n.Child("arguments"))

	return len(args) == 1 && args[0].Kind == "null"
}

func (p *fieldProof) publish(to *fieldInventory) {
	id := mutationIdentity{node: p.init}
	if p.dictionary {
		id.constructor = "return:Object.create"
	}

	for _, n := range p.roots {
		to.uses[n] = id
		if !p.dictionary {
			to.arrays[n] = true
		}
	}

	if p.elements {
		id.symbol = "element"
		for _, n := range p.items {
			to.uses[n] = id
			to.arrays[n] = true
		}
	}
}

// Do not use the initializer as proof if the field escapes, is rebound,
// or a method could operate on a borrowed receiver. Inspect the complete
// module, including callbacks that may run after the constructor returns.
func (p *fieldProof) inspect(n, parent, outer, call *jsNode) bool {
	s := p.s
	if !s.step() || n.Invalid {
		return false
	}

	if core := fieldExpr(n); core != n {
		return core != nil && p.inspect(core, parent, outer, call)
	}

	switch n.Kind {
	case "this":
		if parent == nil || fieldExpr(parent.Child("object")) != n || s.memberName(parent) == "" {
			return false
		}
	case "member_expression", "subscript_expression":
		if !p.member(n, parent, outer, call) {
			return false
		}
	case "decorator":
		return false
	case "return_statement":
		sc := s.scopes[n]
		if sc != nil && s.classMethods[sc.boundary] == p.body && s.text(sc.boundary.Child("name")) == "constructor" {
			return false
		}
	}

	for _, child := range n.Children {
		if !p.inspect(child, n, parent, outer) {
			return false
		}
	}

	return true
}

func (p *fieldProof) member(n, parent, outer, call *jsNode) bool {
	s := p.s

	key := s.memberName(n)
	switch key {
	case "prototype", "call", "apply", "bind":
		return false
	}

	if !p.safeDispatch(n, parent, key) {
		return false
	}

	if key != p.name {
		return true
	}

	obj := fieldExpr(n.Child("object"))

	sc := s.scopes[n]
	if obj == nil || obj.Kind != "this" || sc == nil || s.classMethods[sc.boundary] != p.body || parent == nil {
		return false
	}

	p.roots = append(p.roots, n)
	if !p.dictionary {
		return s.arrayObservation(n, parent, outer)
	}

	if parent.Kind == "arguments" && outer != nil && outer.Kind == "call_expression" {
		fn := outer.Child("function")
		return fn != nil && s.memberName(fn) == "keys" && s.text(fn.Child("object")) == "Object" && s.owner(fn.Child("object")) == nil
	}

	if parent.Kind != "subscript_expression" || fieldExpr(parent.Child("object")) != n || outer == nil {
		return false
	}

	p.items = append(p.items, parent)

	switch outer.Kind {
	case "assignment_expression":
		rhs := fieldExpr(outer.Child("right"))
		if fieldExpr(outer.Child("left")) != parent || rhs == nil || rhs.Kind != "array" || call == nil || call.Kind != "expression_statement" {
			return false
		}

		p.elements = true

		return true
	case "unary_expression":
		op := s.text(outer.Child("operator"))
		return op == "!" || op == "delete"
	case "variable_declarator":
		return s.arrayAlias(outer)
	}

	return s.arrayObservation(parent, outer, call)
}

func (s *script) arrayObservation(n, parent, outer *jsNode) bool {
	if parent == nil || parent.Kind != "member_expression" || fieldExpr(parent.Child("object")) != n {
		return false
	}

	method := s.memberName(parent)
	if method == "length" {
		return true
	}

	if outer == nil || outer.Kind != "call_expression" || outer.Child("function") != parent {
		return false
	}

	switch method {
	case "push", "shift", "pop", "unshift", "splice", "slice", "includes", "indexOf", "join":
		return true
	}

	return s.traversal(n, parent, outer) != ""
}

func (s *script) arrayAlias(decl *jsNode) bool {
	id := decl.Child("name")
	if id == nil || id.Kind != "identifier" {
		return false
	}

	sc := s.owner(id)
	if sc == nil || len(sc.changed[s.text(id)]) != 0 {
		return false
	}

	refs := s.recordReferences(sc.boundary)[callbackBinding{sc, s.text(id)}]
	for _, r := range refs {
		if r.node != id && !s.arrayObservation(r.node, r.parent, r.outer) {
			return false
		}
	}

	return len(refs) > 0
}

func (f *frame) instanceArray(n *jsNode) bool {
	n = fieldExpr(n)
	if n == nil || f.instance == nil || f.instance.module != f.s || n.Kind != "member_expression" && n.Kind != "subscript_expression" {
		return false
	}

	s := f.s
	if id := s.fieldIdentity(n); id.node == nil {
		return false
	}

	s.indexMutations()

	inventory := s.fieldsFor(f.instance.body)
	if !inventory.arrays[n] || s.mutations["*"] || s.mutations["global:*"] {
		return false
	}

	id := inventory.uses[n]

	return id.constructor == "" || !s.replacedBinding(id.constructor)
}

func (s *script) uniqueField(body *jsNode, name string) bool {
	count := 0

	for _, m := range body.Children {
		if !s.step() {
			return false
		}

		key := m.Child("name")
		if key == nil {
			key = m.Child("property")
		}

		if key == nil {
			continue
		}

		if key.Kind == "computed_property_name" {
			return false
		}

		if s.key(key) == name {
			count++
		}

		if m.Kind == "method_definition" && s.key(key) == "constructor" {
			for _, p := range jsArgs(m.Child("parameters")) {
				if hasModifier(p) && s.text(p.Child("pattern")) == name {
					return false
				}
			}
		}
	}

	return count == 1
}

// Strip grouping and type-only wrappers without resolving a different
// binding. A depth overflow or malformed wrapper cannot establish ownership.
func fieldExpr(n *jsNode) *jsNode {
	for depth := 0; n != nil && !n.Invalid && depth < 32; depth++ {
		switch n.Kind {
		case "parenthesized_expression", "non_null_expression", "as_expression", "satisfies_expression":
			n = firstJS(n)
		default:
			return n
		}
	}

	return nil
}

// Check every use, so even a write after the call or in another method
// invalidates the method identity for a later invocation.
func (p *fieldProof) safeDispatch(n, parent *jsNode, key string) bool {
	if n.Start < p.body.Start || n.End > p.body.End || parent == nil {
		return true
	}

	obj := fieldExpr(n.Child("object"))
	if obj == nil || obj.Kind != "this" {
		return true
	}

	local, declared := p.methods[key]
	if parent.Kind == "call_expression" && fieldExpr(parent.Child("function")) == n {
		return local
	}

	return !declared
}
