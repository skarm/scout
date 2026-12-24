package configuration

// A primitive has no own method properties. An array freshly produced by
// standard entries/keys/values or split has not escaped to another binding.
func (s *script) methodChanged(receiver *jsNode, kind, method string) bool {
	if (kind == "string" || kind == "number") && s.sharedMutations().primitiveChanged(kind, method) {
		return true
	}

	if !s.overridden(receiver, method) {
		return false
	}

	if s.mutations[method] || s.mutations["*"] || s.changedProperty(mutationIdentity{symbol: "prototype:object"}, method) {
		return true
	}

	if kind == "string" || kind == "number" {
		return s.changedProperty(mutationIdentity{symbol: "prototype:" + kind}, method)
	}

	if kind != "array" || receiver.Kind != "call_expression" || s.changedProperty(mutationIdentity{symbol: "prototype:array"}, method) {
		return true
	}

	fn := receiver.Child("function")
	if fn == nil {
		return true
	}

	obj := fn.Child("object")
	switch s.text(fn.Child("property")) {
	case "keys", "values", "entries":
		return s.builtinGlobal(obj) != "Object"
	case "split":
		args := jsArgs(receiver.Child("arguments"))
		return len(args) > 0 && s.builtinType(args[0]) != "string"
	}

	return true
}
