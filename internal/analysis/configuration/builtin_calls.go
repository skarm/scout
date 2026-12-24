package configuration

import "strings"

// Only classify methods on a resolved receiver. Keep input provenance across
// conversions, including callbacks that return a new value.
func (f *frame) builtinCall(n, receiver *jsNode, method, v string, args []*jsNode, values []string) (string, bool) {
	s := f.s

	kind, element := f.dispatchTypes(n, receiver, method)
	if kind == "" {
		return "", false
	}

	result := f.x.combine(v, f.x.combine(values...))

	for i, a := range args {
		if !callbackSlot(kind, method, i) {
			continue
		}

		if kind == "array" && s.builtinGlobal(a) == "Boolean" {
			continue
		}

		inputs := callbackInputs(kind, method, v, result)
		if a.Kind != "string" && a.Kind != "template_string" && a.Kind != "null" {
			result = f.x.combine(result, f.forwardElement(n, f.resolveCallback(a, 0), inputs, nil, callbackElement(element, method)))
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
	if kind == "array" && method == "sort" {
		return i == 0
	}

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
	case "dirent":
		methods = "isDirectory isFile isSymbolicLink isFIFO isSocket isBlockDevice isCharacterDevice"
	case "buffer":
		methods = "toString subarray slice"
	case "Buffer":
		methods = "from concat alloc allocUnsafe"
	case "decoder":
		methods = "write end"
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
		methods = "push pop shift unshift splice concat slice join sort includes indexOf lastIndexOf reduce reduceRight map flatMap filter some every find forEach"
	case "promise":
		methods = "then catch finally"
	case "number":
		methods = "toString toFixed toExponential toPrecision"
	case "string":
		methods = "charAt trim trimStart trimEnd split startsWith endsWith includes indexOf lastIndexOf repeat charCodeAt padStart padEnd match normalize replace replaceAll toLowerCase toUpperCase slice substring"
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

	s.propertyWrites = map[mutationIdentity]map[string]bool{}
	for _, w := range s.writes {
		if !s.step() {
			break
		}

		lhs := w.Child("left")
		if w.Kind == "update_expression" || w.Kind == "unary_expression" {
			lhs = w.Child("argument")
		}

		s.indexWriteTarget(lhs)
	}

	for _, call := range s.calls {
		if !s.step() {
			break
		}

		s.indexMutationCall(call)
	}

	s.propagateGlobalWrites()

	if s.left <= 0 || s.ctx.Err() != nil {
		s.mutations["global:*"] = true
		s.mutations["*"] = true
	}
}

func (s *script) overridden(receiver *jsNode, method string) bool {
	s.indexMutations()

	if s.mutations[method] || s.mutations["*"] {
		return true
	}

	if len(s.propertyWrites) == 0 {
		return false
	}

	for _, target := range s.mutationTargets(receiver) {
		if target.symbol == "return:Object.assign" {
			if s.replacedBinding(target.symbol) {
				return true
			}

			continue
		}

		if target == (mutationIdentity{}) {
			// A receiver of unknown origin can alias any mutated target.
			if s.mutations["any:"+method] || s.mutations["any:*"] {
				return true
			}
		} else if s.changedProperty(target, method) {
			return true
		}
	}

	return s.prototypeChanged(receiver, method)
}

func callbackInputs(kind, method, v, result string) []string {
	inputs := []string{v}
	if kind == "array" {
		inputs = []string{v, "", v}
	}

	switch method {
	case "sort":
		inputs = []string{v, v}
	case "reduce", "reduceRight":
		inputs = []string{result, v, "", v}
	case "from":
		inputs = []string{result}
	case "parse", "stringify":
		inputs = []string{"", result}
	}

	return inputs
}

func (f *frame) dispatchTypes(n, receiver *jsNode, method string) (string, string) {
	s := f.s

	kind := s.builtinGlobal(receiver)
	if kind == "" {
		kind = f.valueType(receiver)
		if kind == "" && s.nodeBuffer(receiver) {
			kind = "Buffer"
		}
	}

	if kind == "" && standardMethod("array", method) && s.listingChain(receiver) {
		kind = "array"
	}

	if kind == stringOrHole && directMember(n, n.Child("function")) {
		kind = "string"
	}

	element := elementType(kind)
	if element != "" && !f.s.immediateCollection(receiver) && f.s.unsharedInitializer(receiver) == nil {
		f.cause(receiver, "collection_escape")

		element = ""
		kind = "array"
	}

	if element != "" {
		kind = "array"
	}

	if !standardMethod(kind, method) || s.methodChanged(receiver, kind, method) && !(kind == "array" && f.isolatedReceiver(receiver) && !s.freshMethodChanged(method)) {
		return "", ""
	}

	if element == "" && kind == "array" && callbackSlot(kind, method, 0) && f.splitStrings(receiver) {
		element = "string"
	}

	return kind, element
}
