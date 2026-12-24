package configuration

import (
	"maps"
	"slices"
	"strings"
)

// Treat a direct allocation as local only while the captured source uses
// the object exclusively as a method receiver. In particular a binding
// exposed to external code could be mutated between handler invocations.
func (s *script) localAllocations(body *jsNode, methods map[string]bool) bool {
	decl := s.classMethods[body]
	if decl == nil {
		return false
	}

	name := s.text(decl.Child("name"))
	if s.scopes[s.root].values[name] != decl {
		return false
	}

	if !s.localConstructors(decl, name, methods) {
		return false
	}

	if s.graph == nil {
		return true
	}

	for _, path := range slices.Sorted(maps.Keys(s.graph.addresses)) {
		other := s.graph.modules[s.graph.addresses[path]]
		if other == nil || other == s {
			continue
		}

		if !s.step() {
			return false
		}

		for _, imp := range other.imports {
			if !s.step() {
				return false
			}

			module, symbol, _ := strings.Cut(imp, "#")
			if symbol != name {
				continue
			}

			if _, target := s.graph.target(other, module, symbol); target != decl {
				continue
			}

			if !other.localConstructors(decl, name, methods) {
				return false
			}

			break
		}
	}

	return true
}

func (s *script) localConstructors(decl *jsNode, name string, methods map[string]bool) bool {
	if s.indirectBindings {
		return false
	}

	scope := s.scopes[s.root]

	refs := s.recordReferences(s.root)
	if refs == nil {
		return false
	}

	for key, list := range refs {
		if !s.step() {
			return false
		}

		binding := scope.values[key.name]
		if binding == nil {
			continue
		}

		if binding != decl {
			module, symbol, _ := strings.Cut(s.imports[binding], "#")
			if symbol != name || s.graph == nil {
				continue
			}

			if _, target := s.graph.target(s, module, symbol); target != decl {
				continue
			}
		}

		if !s.constructorSites(list, binding, decl, methods) {
			return false
		}
	}

	return true
}

func (s *script) constructorSites(list []recordUse, binding, decl *jsNode, methods map[string]bool) bool {
	for _, r := range list {
		if r.node.Start >= binding.Start && r.node.End <= binding.End && binding != decl {
			continue
		}

		if r.parent == nil || r.parent.Kind != "new_expression" || r.parent.Child("constructor") != r.node || r.outer == nil {
			return false
		}

		switch r.outer.Kind {
		case "variable_declarator":
			if s.exportedReceiver(r.outer) || !s.receiverUses(r.outer.Child("name"), methods, true) {
				return false
			}
		case "required_parameter", "optional_parameter":
			if !s.receiverUses(r.outer.Child("pattern"), methods, false) {
				return false
			}
		case "member_expression":
			if !s.directReceiver(r.parent, r.outer, r.call, methods) {
				return false
			}
		default:
			return false
		}
	}

	return true
}

func (s *script) receiverUses(id *jsNode, methods map[string]bool, forward bool) bool {
	if s.indirectBindings || id == nil || id.Kind != "identifier" {
		return false
	}

	sc := s.owner(id)
	if sc == nil || len(sc.changed[s.text(id)]) != 0 {
		return false
	}

	refs := s.recordReferences(sc.boundary)[callbackBinding{sc, s.text(id)}]
	for _, r := range refs {
		if !s.step() {
			return false
		}

		if r.node == id || s.directReceiver(r.node, r.parent, r.outer, methods) {
			continue
		}

		if !forward || r.parent == nil || r.parent.Kind != "arguments" || !s.localForward(r.node, r.outer, methods) {
			return false
		}
	}

	return len(refs) > 0
}

func (s *script) directReceiver(n, parent, outer *jsNode, methods map[string]bool) bool {
	if parent == nil || outer == nil || parent.Kind != "member_expression" || parent.Child("object") != n || outer.Kind != "call_expression" || outer.Child("function") != parent {
		return false
	}

	return methods[s.memberName(parent)]
}

func (s *script) localForward(n, call *jsNode, methods map[string]bool) bool {
	if call == nil || call.Kind != "call_expression" {
		return false
	}

	fn := call.Child("function")
	if fn == nil || fn.Kind != "identifier" {
		return false
	}

	i := slices.Index(directArguments(jsArgs(call.Child("arguments"))), n)

	target, other := s.resolve(fn), s
	if module, name := s.importedSymbol(fn); module != "" && s.graph != nil {
		other, target = s.graph.target(s, module, name)
	}

	if target == nil || target.Kind != "function_declaration" || other == nil || i < 0 {
		return false
	}

	params := jsArgs(target.Child("parameters"))
	if i >= len(params) {
		return false
	}

	return other.receiverUses(params[i].Child("pattern"), methods, false)
}

// A module export hands the instance to callers outside the capture.
func (s *script) exportedReceiver(decl *jsNode) bool {
	if sc := s.scopes[decl]; sc == nil || sc.boundary != s.root {
		return false
	}

	for _, stmt := range s.root.Children {
		if !s.step() {
			return true
		}

		if stmt.Kind == "export_statement" && stmt.Start <= decl.Start && stmt.End >= decl.End {
			return true
		}
	}

	return false
}

// A method call hands its receiver to the callee. Only a unique local
// method can be inspected for escapes. A field initializer or constructor
// parameter may shadow a prototype method even without an explicit write.
func (s *script) localMethods(body *jsNode) map[string]bool {
	methods := map[string]bool{}

	for _, m := range body.Children {
		if m.Kind != "method_definition" || staticMethod(m) || m.Child("name") == nil {
			continue
		}

		name := s.key(m.Child("name"))
		if name == "" || name == "constructor" || !s.uniqueField(body, name) {
			continue
		}

		methods[name] = plainMethod(m)
	}

	return methods
}

func plainMethod(m *jsNode) bool {
	for _, child := range m.Children {
		switch child.Kind {
		case "get", "set", "decorator":
			return false
		}
	}

	return true
}
