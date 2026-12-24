package configuration

import (
	"maps"

	"github.com/skarm/scout/report"
)

// Synthetic callback arguments are supplied by the library, not the
// expression that passed the callback into the library.
func (f *frame) callbackCall(n *jsNode, s *script, fn *jsNode, inputs []string) string {
	return f.x.call(s, fn, inputs, append(f.via, f.s.ref(n)), f, f, nil)
}

func (f *frame) parameterType(n *jsNode) string {
	if n == nil || n.Kind != "identifier" || len(f.paramTypes) == 0 && len(f.elements) == 0 {
		return ""
	}

	sc := f.s.owner(n)
	if sc == nil {
		return ""
	}

	if len(sc.changed[f.s.text(n)]) > 0 {
		p := sc.values[f.s.text(n)]
		if kind := f.paramTypes[p]; kind != "" {
			defs, ok := f.s.definitions(n)
			if ok && len(defs) == 1 && defs[0] == p {
				return kind
			}
		}

		return ""
	}

	if t := f.elements[callbackBinding{sc, f.s.text(n)}]; t != "" {
		return t
	}

	return f.paramTypes[sc.values[f.s.text(n)]]
}

func (f *frame) valueType(n *jsNode) string {
	if n == nil {
		return ""
	}

	if f.recordArray(n) || f.instanceArray(n) {
		return "array"
	}

	if t := f.parameterType(n); t != "" {
		if t == projectedArgument {
			return "array"
		}

		return t
	}

	if n.Kind == "member_expression" && f.s.text(n.Child("property")) == "name" && f.parameterType(n.Child("object")) == "dirent" && !f.s.overridden(n.Child("object"), "name") {
		return "string"
	}

	t := f.s.builtinType(n)
	if t == "" && (f.derivedArray(n) || f.splitStrings(n)) {
		return "array"
	}

	if t == "" && len(f.elements) > 0 && n.Kind == "call_expression" {
		t = f.stringChain(n, 0)
	}

	if t != "" || len(f.paramTypes) == 0 {
		return t
	}

	types := maps.Clone(f.paramTypes)
	for p, kind := range types {
		if kind == projectedArgument {
			types[p] = "array"
		}
	}

	if f.stringFromParameter(n) {
		return "string"
	}

	return f.s.builtinValue(n, types)
}

func directArguments(actual []*jsNode) []*jsNode {
	for i, n := range actual {
		if n.Kind == "spread_element" {
			return actual[:i]
		}
	}

	return actual
}

func (f *frame) argumentType(actual []*jsNode, i int) string {
	if i >= len(actual) {
		return ""
	}

	if f.splitElement(actual[i]) {
		return stringOrHole
	}

	switch t := f.valueType(actual[i]); t {
	case "string", "number", stringOrHole:
		return t
	case "array":
		if f.s.borrowedArgument(actual[i], f.parameterType(actual[i])) || f.transferableArray(actual, i) && f.s.arrayArgument(actual[i], true) {
			return projectedArgument
		}

		if f.s.arrayArgument(actual[i], f.parameterType(actual[i]) == "array") {
			return t
		}
	}

	return ""
}

// No declaration annotation or unexecuted default establishes the type.
func (s *script) functionResult(call *jsNode, seen map[*jsNode]string, awaited bool) string {
	fn := call.Child("function")
	if fn == nil || fn.Kind != "identifier" || len(seen) >= 48 {
		return ""
	}

	owner := s.owner(fn)
	if owner == nil || len(owner.changed[s.text(fn)]) != 0 {
		return ""
	}

	target := owner.values[s.text(fn)]

	other := s
	if mod, name := s.importedSymbol(fn); mod != "" && s.graph != nil {
		other, target = s.graph.target(s, mod, name)
		if other == nil || len(other.scopes[other.root].changed[name]) != 0 {
			return ""
		}
	}

	if target == nil || target.Kind != "function_declaration" || seen[target] != "" {
		return ""
	}

	for _, c := range target.Children {
		if c.Kind == "*" || c.Kind == "async" && !awaited {
			return ""
		}
	}

	body := jsArgs(target.Child("body"))
	if !terminalStatement(target.Child("body")) {
		return ""
	}

	local := s.parameterValues(call, target, seen)
	if !awaited && other == s && len(body) == 1 && body[0].Kind == "return_statement" {
		for _, expr := range jsArgs(body[0]) {
			if expr.Kind != "return" {
				return s.builtinValue(expr, local)
			}
		}
	}

	return other.commonReturn(target.Child("body"), local)
}

func enclosesCall(outer, inner report.SourceRef) bool {
	return outer.Path == inner.Path && outer.SHA256 == inner.SHA256 && outer.ByteStart <= inner.ByteStart && outer.ByteEnd >= inner.ByteEnd && (outer.ByteStart != inner.ByteStart || outer.ByteEnd != inner.ByteEnd)
}

func (f *frame) bindType(parent *frame, i int, actual []*jsNode, p, original *jsNode) {
	if parent != nil && i < len(actual) && p.Kind == "identifier" {
		if kind := parent.argumentType(actual, i); kind != "" {
			if kind == stringOrHole {
				if _, fallback := parameterDefault(original); fallback != nil || original.Kind != "required_parameter" || f.s.indirectBindings {
					return
				}
			}

			if f.paramTypes == nil {
				f.paramTypes = map[*jsNode]string{}
			}

			f.paramTypes[original] = kind
		}
	}
}

// On an unknown receiver the array convention is only one possible
// dispatch. Retain the receiver and arguments even if a callback ignores them.
func (f *frame) collectionFallback(n *jsNode, method, v string, args []*jsNode, values []string) string {
	f.cause(n, "unverified_receiver")
	result := f.x.combine(v, f.x.combine(values...))

	if len(args) == 0 {
		// A comparator can be omitted. An unresolved method still receives
		// the collection itself, even with no explicit arguments.
		return result
	}

	inputs := callbackInputs("array", method, v, result)

	return f.x.combine(result, f.forward(n, f.resolveCallback(args[0], 0), inputs, nil))
}

// An array parameter can cross a module boundary only if every origin
// is a literal and no own method or prototype was written at the caller.
func (s *script) arrayArgument(n *jsNode, forwarded bool) bool {
	s.indexMutations()

	if s.mutations["*"] || len(s.propertyWrites[mutationIdentity{symbol: "prototype:array"}]) > 0 || len(s.propertyWrites[mutationIdentity{symbol: "prototype:object"}]) > 0 {
		return false
	}

	s.left -= len(s.mutations)
	if s.left <= 0 {
		return false
	}

	for k := range s.mutations {
		if standardMethod("array", k) {
			return false
		}
	}

	if forwarded {
		return true
	}

	a := s.choices(n)
	if a.unknown || len(a.nodes) == 0 {
		return false
	}

	for _, v := range a.nodes {
		if v.Kind != "array" || len(s.propertyWrites[mutationIdentity{node: v}]) > 0 {
			return false
		}
	}

	return true
}

func (s *script) parameterValues(call, target *jsNode, seen map[*jsNode]string) map[*jsNode]string {
	args := jsArgs(call.Child("arguments"))
	local := maps.Clone(seen)

	local[target] = "active"
	for i, p := range jsArgs(target.Child("parameters")) {
		if i >= len(args) || args[i].Kind == "spread_element" {
			break
		}

		if p.Kind != "required_parameter" || p.Child("value") != nil {
			continue
		}

		if kind := s.builtinValue(args[i], seen); kind == "string" || kind == "number" || kind == stringOrHole {
			local[p] = kind
		}
	}

	return local
}

// A nested callback can read stable primitive or borrowed array bindings of its lexical
// parent. A same-named argument in a different activation is not a capture.
func (f *frame) captureTypes(parent *frame, fn *jsNode) {
	if f.s.indirectBindings {
		return
	}

	for param, kind := range parent.paramTypes {
		if (kind != "string" && kind != "number" && kind != projectedArgument) || param == nil {
			continue
		}

		sc := f.s.scopes[param]
		if sc == nil || sc.boundary == nil || sc.boundary == fn || sc.boundary.Start > fn.Start || sc.boundary.End < fn.End {
			continue
		}

		id, _ := parameterDefault(param)
		if id == nil || id.Kind != "identifier" || len(sc.changed[f.s.text(id)]) > 0 {
			continue
		}

		if kind == projectedArgument && !f.s.arrayBorrow(id, 0) {
			continue
		}

		if f.paramTypes == nil {
			f.paramTypes = map[*jsNode]string{}
		}

		f.paramTypes[param] = kind
	}
}

func (f *frame) stringFromParameter(n *jsNode) bool {
	if n.Kind != "identifier" || f.s.indirectBindings {
		return false
	}

	sc := f.s.owner(n)
	if sc == nil {
		return false
	}

	name := f.s.text(n)
	init, writes := sc.values[name], sc.changed[name]

	return init != nil && init.Kind == "identifier" && f.parameterType(init) == "string" && len(writes) > 0 && len(writes) <= 64 && f.s.stringUpdates(sc, name, writes)
}
