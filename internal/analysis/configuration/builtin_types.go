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
	case "array", "string", "regex":
		result = n.Kind
	case "number":
		if !strings.HasSuffix(s.text(n), "n") {
			result = "number"
		}
	case "template_string":
		result = "string"
	case "new_expression":
		result = constructorType(s.builtinGlobal(n.Child("constructor")))
	case "call_expression":
		result = s.builtinCallType(n, seen)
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

	if s.mutations["global:"+name] || s.mutations["global:*"] {
		return ""
	}

	switch name {
	case "JSON", "Promise", "Math", "Array", "Object", "String", "Number", "Map", "Set", "RegExp", "console", "process":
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

	obj := fn.Child("object")
	if obj == nil {
		return ""
	}

	method := s.text(fn.Child("property"))
	if method == "" || s.overridden(obj, method) {
		return ""
	}

	switch s.builtinGlobal(obj) {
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

	kind := s.builtinValue(obj, seen)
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
	case "string":
		switch method {
		case "split":
			return "array"
		case "charCodeAt", "indexOf", "lastIndexOf":
			return "number"
		case "replace", "replaceAll", "trim", "trimEnd", "trimStart", "slice", "substring", "substr", "concat", "repeat", "padStart", "padEnd", "toLowerCase", "toUpperCase", "normalize", "charAt":
			return "string"
		}
	case "array":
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
