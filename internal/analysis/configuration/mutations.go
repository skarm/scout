package configuration

import "strings"

// Literal allocations are distinguished by syntax node. Global objects,
// module singletons and prototypes instead have stable symbolic identities.
// The zero value means that any receiver is possible.
type mutationIdentity struct {
	node                *jsNode
	symbol, constructor string
}

func (s *script) changedProperty(target mutationIdentity, method string) bool {
	keys := s.propertyWrites[target]
	return keys[method] || keys["*"]
}

func (s *script) prototypeChanged(receiver *jsNode, method string) bool {
	if s.changedProperty(mutationIdentity{symbol: "prototype:object"}, method) {
		return true
	}

	if receiver == nil || receiver.Kind == "identifier" && s.owner(receiver) == nil {
		return false
	}

	kind := s.types[receiver]
	if kind == "" {
		return s.mutations["prototype:"+method] || s.mutations["prototype:*"]
	}

	return s.changedProperty(mutationIdentity{symbol: "prototype:" + kind}, method)
}

func (s *script) indexWriteTarget(lhs *jsNode) {
	if lhs == nil || !s.step() {
		return
	}

	switch lhs.Kind {
	case "identifier", "shorthand_property_identifier_pattern":
		if s.owner(lhs) == nil {
			s.mutations["global:"+s.text(lhs)] = true
		}
	case "as_expression", "satisfies_expression", "non_null_expression":
		s.indexWriteTarget(firstJS(lhs))
	case "array_pattern", "object_pattern", "parenthesized_expression", "rest_pattern":
		for _, child := range lhs.Children {
			s.indexWriteTarget(child)
		}
	case "assignment_pattern":
		s.indexWriteTarget(lhs.Child("left"))
	case "pair_pattern":
		s.indexWriteTarget(lhs.Child("value"))
	case "member_expression", "subscript_expression":
		s.writeProperties(lhs.Child("object"), []string{s.memberName(lhs)})
	}
}

func (s *script) writeProperties(n *jsNode, keys []string) {
	for _, target := range s.mutationTargets(n) {
		if !s.step() {
			return
		}

		for _, key := range keys {
			if !s.step() {
				return
			}

			if key == "" || key == "__proto__" {
				key = "*"
			}

			s.recordMutation(target, key)
		}
	}
}

func (s *script) recordMutation(target mutationIdentity, key string) {
	if target.symbol == "global" || target == (mutationIdentity{}) {
		s.mutations["global:"+key] = true
	}

	if target == (mutationIdentity{}) {
		s.mutations[key] = true
		return
	}

	if s.propertyWrites[target] == nil {
		s.propertyWrites[target] = map[string]bool{}
	}

	s.propertyWrites[target][key] = true

	s.mutations["any:"+key] = true
	if strings.HasPrefix(target.symbol, "prototype:") {
		s.mutations["prototype:"+key] = true
	}

	if key == "prototype" && strings.HasPrefix(target.symbol, "builtin:") {
		s.mutations["*"] = true
	}
}

func (s *script) memberName(n *jsNode) string {
	if prop := n.Child("property"); prop != nil {
		return s.text(prop)
	}

	idx := n.Child("index")
	if idx != nil && idx.Kind == "number" {
		return "[numeric]"
	}
	// Arithmetic other than addition always yields a number or bigint on
	// normal completion. Its property key cannot be a named builtin method.
	if idx != nil && idx.Kind == "binary_expression" {
		switch s.text(idx.Child("operator")) {
		case "-", "*", "/", "%", "**", ">>", ">>>", "<<", "&", "|", "^":
			return "[numeric]"
		}
	}

	return s.staticKey(idx)
}

func (s *script) staticKey(n *jsNode) string {
	if n != nil && (n.Kind == "string" || n.Kind == "template_string") {
		return s.key(n)
	}

	return ""
}

func (s *script) indexMutationCall(call *jsNode) {
	fn := call.Child("function")
	if fn == nil {
		return
	}

	if fn.Kind == "identifier" {
		for _, candidate := range s.choices(fn).nodes {
			s.indexMutator(call, candidate)
		}

		return
	}

	s.indexMutator(call, fn)
}

func (s *script) indexMutator(call, fn *jsNode) {
	method := s.memberName(fn)
	switch method {
	case "assign", "defineProperties", "defineProperty", "setPrototypeOf":
	case "set", "deleteProperty":
		if !s.reflectReceiver(fn.Child("object")) {
			return
		}
	default:
		return
	}

	args := jsArgs(call.Child("arguments"))
	if len(args) < 2 {
		return
	}

	switch method {
	case "assign", "defineProperties":
		for _, arg := range args[1:] {
			if arg.Kind != "object" {
				s.writeProperties(args[0], []string{"*"})
				return
			}

			var keys []string

			for _, member := range jsArgs(arg) {
				if !s.step() {
					return
				}

				keys = append(keys, s.assignedKey(member))
			}

			if len(keys) > 0 {
				s.writeProperties(args[0], keys)
			}
		}
	case "setPrototypeOf":
		s.writeProperties(args[0], []string{"*"})
	default:
		s.writeProperties(args[0], []string{s.staticKey(args[1])})
	}
}

func (s *script) assignedKey(member *jsNode) string {
	if member.Kind == "shorthand_property_identifier" {
		return s.text(member)
	}

	key := member.Child("key")
	if key == nil {
		key = member.Child("name")
	}

	if key == nil {
		return ""
	}

	if key.Kind == "computed_property_name" {
		return s.staticKey(firstJS(key))
	}

	return s.key(key)
}

// A replaced global can alias another builtin. A replaced constructor can
// likewise return the global object. Propagate newly possible writes until
// no further global bindings can change.
func (s *script) propagateGlobalWrites() {
	pending := make(map[string][]map[string]bool)

	for target, keys := range s.propertyWrites {
		if !s.step() {
			return
		}

		name := target.constructor
		switch {
		case strings.HasPrefix(target.symbol, "builtin:"):
			name = strings.TrimPrefix(target.symbol, "builtin:")
		case target.symbol == "return:Object.assign":
			name = target.symbol
		}

		if name != "" {
			pending[name] = append(pending[name], keys)
		}
	}

	for len(pending) > 0 && s.promoteWrites(pending) {
	}
}

func (s *script) promoteWrites(pending map[string][]map[string]bool) bool {
	// Reserve a whole round before publishing it. Otherwise a write can
	// make another name eligible in the same round depending on map order,
	// changing both the cost and the evidence retained at the quota.
	var ready []string

	for name, all := range pending {
		if !s.step() {
			return false
		}

		if !s.replacedBinding(name) {
			continue
		}

		for _, keys := range all {
			if len(keys) >= s.left {
				s.left = 0
				return false
			}

			s.left -= len(keys)
		}

		ready = append(ready, name)
	}

	for _, name := range ready {
		for _, keys := range pending[name] {
			for key := range keys {
				s.recordMutation(mutationIdentity{}, key)
			}
		}

		delete(pending, name)
	}

	return len(ready) > 0
}

func (s *script) replacedBinding(name string) bool {
	if name == "return:Object.create" {
		return s.mutations["global:Object"] || s.mutations["global:*"] || s.mutations["create"] || s.mutations["*"] || s.changedProperty(globalIdentity("Object"), "create") || s.changedProperty(globalIdentity("Object"), "keys") || s.mutations["keys"]
	}

	if name == "return:Object.assign" {
		return s.mutations["global:Object"] || s.mutations["global:*"] || s.mutations["assign"] || s.mutations["*"] || s.changedProperty(globalIdentity("Object"), "assign")
	}

	return s.mutations["global:"+name] || s.mutations["global:*"]
}

func (s *script) reflectReceiver(receiver *jsNode) bool {
	for _, target := range s.mutationTargets(receiver) {
		if target == globalIdentity("Reflect") {
			return true
		}
	}

	return false
}
