package configuration

import "strings"

// Only classify methods on a resolved receiver. Keep input provenance across
// conversions, including callbacks that return a new value.
func (f *frame) builtinCall(n, receiver *jsNode, method, v string, args []*jsNode, values []string) (string, bool) {
	s := f.s

	kind := s.builtinGlobal(receiver)
	if kind == "" {
		kind = s.builtinType(receiver)
	}

	if !standardMethod(kind, method) || s.overridden(receiver, method) {
		return "", false
	}

	result := f.x.combine(v, f.x.combine(values...))

	for i, a := range args {
		if !callbackSlot(kind, method, i) {
			continue
		}

		inputs := []string{v}

		switch method {
		case "reduce", "reduceRight":
			inputs = []string{result, v}
		case "from":
			inputs = []string{result}
		case "parse", "stringify":
			inputs = []string{"", result}
		}

		opts := s.choices(a)

		targets := opts.functions()
		for _, cb := range targets {
			result = f.x.combine(result, f.follow(n, s, cb, inputs))
		}

		if opts.unknown || len(targets) != len(opts.nodes) && a.Kind != "string" && a.Kind != "template_string" && a.Kind != "null" {
			f.cause(n, "callback_target")
		}
	}

	if kind == "Object" && method == "assign" && len(args) > 0 && args[0].Kind == "identifier" {
		f.bind(args[0], result)
	}

	if kind == "set" || kind == "map" || kind == "array" {
		switch method {
		case "add", "push", "set", "unshift", "splice":
			if receiver.Kind == "identifier" {
				f.bind(receiver, result)
			}
		}
	}

	return result, true
}

func callbackSlot(kind, method string, i int) bool {
	if kind == "Array" && method == "from" {
		return i == 1
	}

	if kind == "JSON" {
		return i == 1
	}

	if kind == "promise" {
		return i == 0 || method == "then" && i == 1
	}

	if kind == "string" {
		return (method == "replace" || method == "replaceAll") && i == 1
	}

	if kind == "array" && i == 0 {
		switch method {
		case "reduce", "reduceRight", "map", "flatMap", "filter", "some", "every", "find", "forEach":
			return true
		}
	}

	return false
}

func standardMethod(kind, method string) bool {
	if method == "" || strings.ContainsAny(method, " \n\t") {
		return false
	}

	var methods string

	switch kind {
	case "JSON":
		methods = "parse stringify"
	case "Object":
		methods = "assign keys entries values freeze"
	case "Math":
		methods = "min max floor round ceil abs trunc"
	case "Promise":
		methods = "resolve reject race all allSettled any"
	case "console":
		methods = "log info warn error debug"
	case "Array":
		methods = "isArray from of"
	case "String":
		methods = "fromCharCode fromCodePoint"
	case "map":
		methods = "get set has clear delete keys values entries"
	case "set":
		methods = "has add delete clear values keys entries"
	case "array":
		methods = "push pop shift unshift splice concat slice join includes indexOf lastIndexOf reduce reduceRight map flatMap filter some every find forEach"
	case "promise":
		methods = "then catch finally"
	case "string":
		methods = "trim split startsWith endsWith includes indexOf lastIndexOf repeat charCodeAt padStart padEnd match normalize replace replaceAll toLowerCase toUpperCase slice substring"
	case "regex":
		methods = "exec test"
	default:
		return false
	}

	return strings.Contains(" "+methods+" ", " "+method+" ")
}

func (s *script) indexMutations() {
	if s.mutations != nil {
		return
	}

	s.mutations = map[string]bool{}

	s.computedTargets = map[*jsNode]bool{}
	s.assignMutations()

	for _, w := range s.writes {
		if !s.step() {
			s.mutations["global:*"] = true
			s.mutations["*"] = true

			return
		}

		lhs := w.Child("left")
		if lhs == nil {
			continue
		}

		if lhs.Kind == "identifier" && s.owner(lhs) == nil {
			s.mutations["global:"+s.text(lhs)] = true
			continue
		}

		obj := lhs.Child("object")
		if obj == nil {
			continue
		}

		s.indexProperty(obj, lhs)
	}
}

// Even an alias of the receiver may have been modified.
func (s *script) overridden(receiver *jsNode, method string) bool {
	s.indexMutations()

	if s.mutations[method] || s.mutations["*"] {
		return true
	}

	if len(s.computedTargets) > 0 {
		for _, v := range s.choices(receiver).nodes {
			if s.computedTargets[v] {
				return true
			}
		}
	}

	return false
}

func (s *script) assignMutations() {
	for _, call := range s.calls {
		fn := call.Child("function")
		if fn == nil || s.text(fn.Child("property")) != "assign" {
			continue
		}

		args := jsArgs(call.Child("arguments"))
		for _, arg := range args[min(1, len(args)):] {
			if arg.Kind != "object" {
				s.mutations["*"] = true
				return
			}

			for _, member := range jsArgs(arg) {
				key := member.Child("key")
				if key == nil || key.Kind == "computed_property_name" {
					s.mutations["*"] = true
					return
				}

				s.mutations[s.key(key)] = true
			}
		}
	}
}

func (s *script) indexProperty(obj, lhs *jsNode) {
	name := s.text(lhs.Child("property"))
	if name == "" {
		name = "*"
		if i := lhs.Child("index"); i != nil && i.Kind == "string" {
			name = s.key(i)
		}
	}

	if s.text(obj) == "globalThis" || s.text(obj) == "global" {
		s.mutations["global:"+name] = true
	}

	if name == "*" && s.text(obj.Child("property")) == "prototype" {
		s.mutations["*"] = true
	}

	if name == "*" {
		opts := s.choices(obj)
		for _, v := range opts.nodes {
			s.computedTargets[v] = true
		}

		if opts.unknown {
			s.mutations["*"] = true
		}
	} else {
		s.mutations[name] = true
	}
}
