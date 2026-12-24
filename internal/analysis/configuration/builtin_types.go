package configuration

import "strings"

// builtinType only accepts a type common to every known origin. Assertions,
// annotations and default arguments alone never establish an object's type.
func (s *script) builtinType(n *jsNode) string {
	if s.types == nil {
		s.types = map[*jsNode]string{}
	}

	if t, ok := s.types[n]; ok {
		return t
	}

	s.types[n] = ""

	result := s.builtinValue(n, map[*jsNode]string{})
	s.types[n] = result

	return result
}

func (s *script) builtinValue(n *jsNode, seen map[*jsNode]string) string {
	if n == nil || !s.step() {
		return ""
	}

	if result, ok := seen[n]; ok {
		return result
	}

	if len(seen) >= 64 {
		return ""
	}

	seen[n] = ""

	var result string

	switch n.Kind {
	case "identifier", "shorthand_property_identifier", "ternary_expression", "as_expression", "satisfies_expression", "parenthesized_expression", "non_null_expression":
		result = s.definitionType(n, seen)
		if result == "" && s.stringInvariant(n) {
			result = "string"
		}
	case "binary_expression":
		result = s.binaryType(n, seen)
	case "member_expression":
		result = s.memberValueType(n, seen)
	case "array", "string", "regex":
		result = n.Kind
	case "number":
		if !strings.HasSuffix(s.text(n), "n") {
			result = "number"
		}
	case "template_string":
		result = "string"
	case "await_expression":
		for _, c := range n.Children {
			if c.Kind == "call_expression" {
				result = s.functionResult(c, seen, true)
			}
		}

		if result == "" {
			result = s.nodeResult(n)
		}
	case "new_expression":
		result = constructorType(s.builtinGlobal(n.Child("constructor")))
		if result == "" {
			result = s.nodeResult(n)
		}
	case "call_expression":
		result = s.builtinCallType(n, seen)
		if result == "" {
			result = s.nodeResult(n)
		}

		if result == "" {
			result = s.functionResult(n, seen, false)
		}
	}

	seen[n] = result

	return result
}

func (s *script) builtinGlobal(n *jsNode) string {
	if n == nil || n.Kind != "identifier" || s.scopes[n] == nil || s.owner(n) != nil {
		return ""
	}

	name := s.text(n)
	s.indexMutations()

	if s.mutations["global:"+name] || s.mutations["global:*"] || s.sharedMutations().replaced[name] {
		return ""
	}

	switch name {
	case "Boolean", "JSON", "Promise", "Math", "Array", "Object", "String", "Number", "Map", "Set", "RegExp", "console", "process":
	default:
		return ""
	}

	return name
}

func constructorType(name string) string {
	switch name {
	case "Set", "Map", "Array", "Promise":
		return strings.ToLower(name)
	case "RegExp":
		return "regex"
	}

	return ""
}

func (s *script) builtinCallType(call *jsNode, seen map[*jsNode]string) string {
	fn := call.Child("function")
	switch name := s.builtinGlobal(fn); name {
	case "String", "Number":
		return strings.ToLower(name)
	case "Array", "RegExp":
		return constructorType(name)
	}

	if s.nodeExport(fn, "url", "fileURLToPath") {
		return "string"
	}

	if t := s.pathResult(fn); t != "" {
		return t
	}

	obj := fn.Child("object")
	if obj == nil {
		return ""
	}

	method := s.text(fn.Child("property"))

	kind := s.builtinValue(obj, seen)
	if kind == stringOrHole && directMember(call, fn) {
		kind = "string"
	}

	if method == "" || s.methodChanged(obj, kind, method) {
		return ""
	}

	if result := s.globalCallType(call, fn, obj, method); result != "" {
		return result
	}

	if kind == "string" && (method == "split" || method == "replace" || method == "replaceAll") {
		args := jsArgs(call.Child("arguments"))
		if len(args) > 0 {
			pattern := s.builtinValue(args[0], seen)
			if pattern != "string" && pattern != "regex" {
				return ""
			}
		}
	}

	return builtinMethodType(kind, method)
}

func builtinMethodType(kind, method string) string {
	switch kind {
	case "buffer":
		if method == "toString" {
			return "string"
		}

		if method == "slice" || method == "subarray" {
			return "buffer"
		}
	case "decoder":
		if method == "write" || method == "end" {
			return "string"
		}
	case "number":
		if standardMethod(kind, method) {
			return "string"
		}
	case "string":
		switch method {
		case "split":
			return "array"
		case "charCodeAt", "indexOf", "lastIndexOf":
			return "number"
		case "replace", "replaceAll", "trim", "trimEnd", "trimStart", "slice", "substring", "substr", "concat", "repeat", "padStart", "padEnd", "toLowerCase", "toUpperCase", "normalize", "charAt":
			return "string"
		}
	case "dirents", "strings", "array":
		switch method {
		case "slice", "splice", "map", "filter", "flatMap", "flat", "concat", "sort", "reverse":
			return "array"
		case "push", "unshift", "indexOf", "lastIndexOf":
			return "number"
		case "join":
			return "string"
		}
	case "promise":
		switch method {
		case "then", "catch", "finally":
			return "promise"
		}
	case "set":
		if method == "add" {
			return "set"
		}
	case "map":
		if method == "set" {
			return "map"
		}
	}

	return ""
}

func (s *script) definitionType(n *jsNode, seen map[*jsNode]string) string {
	if n.Kind == "identifier" {
		if owner := s.owner(n); owner != nil && len(owner.changed[s.text(n)]) == 0 {
			param := owner.values[s.text(n)]
			if param != nil && param.Kind == "required_parameter" && seen[param] != "" {
				return seen[param]
			}
		}
	}

	var result string

	a := s.choices(n)
	if a.unknown {
		return ""
	}

	for _, v := range a.nodes {
		kind := s.builtinValue(v, seen)
		if kind == "" || result != "" && kind != result {
			return ""
		}

		result = kind
	}

	return result
}

func (s *script) memberValueType(n *jsNode, seen map[*jsNode]string) (result string) {
	if s.text(n.Child("property")) == "name" && s.builtinValue(n.Child("object"), seen) == "dirent" && !s.overridden(n.Child("object"), "name") {
		return "string"
	}

	obj := n.Child("object")
	if s.text(n.Child("property")) == "mode" && s.statsMode(obj) {
		return "number"
	}

	if obj != nil && obj.Kind == "call_expression" && s.pathParse(obj) {
		switch s.text(n.Child("property")) {
		case "root", "dir", "base", "ext", "name":
			result = "string"
		}
	}

	if !s.sharedMutations().path && s.pathModule(obj) && !s.overridden(obj, s.text(n.Child("property"))) {
		switch s.text(n.Child("property")) {
		case "sep", "delimiter":
			result = "string"
		}
	}

	return result
}

func (s *script) globalCallType(call, fn, obj *jsNode, method string) string {
	switch s.builtinGlobal(obj) {
	case "process":
		if method == "cwd" && directMember(call, fn) && !s.sharedMutations().cwd {
			return "string"
		}
	case "String":
		if method == "fromCharCode" || method == "fromCodePoint" {
			return "string"
		}
	case "Array":
		if method == "from" || method == "of" {
			return "array"
		}
	case "Promise":
		switch method {
		case "all", "race", "allSettled", "any", "resolve", "reject":
			return "promise"
		}
	case "Math":
		switch method {
		case "min", "max", "round", "floor", "ceil", "abs", "trunc":
			return "number"
		}
	case "Object":
		switch method {
		case "keys", "values", "entries":
			return "array"
		}
	}

	return ""
}

func (s *script) binaryType(n *jsNode, seen map[*jsNode]string) string {
	switch s.text(n.Child("operator")) {
	case "??":
		left := s.builtinValue(n.Child("left"), seen)
		if left != stringOrHole {
			return left
		}
		// The fallback can replace an out-of-range element with an arbitrary object.
		right := s.builtinValue(n.Child("right"), seen)
		if right == "string" || right == stringOrHole {
			return right
		}
	case "+":
		if s.builtinValue(n.Child("left"), seen) == "string" || s.builtinValue(n.Child("right"), seen) == "string" {
			return "string"
		}
	}

	return ""
}
