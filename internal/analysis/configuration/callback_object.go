package configuration

import (
	"fmt"
	"strings"
)

type callbackObject struct {
	owner   *frame
	literal *jsNode
	unknown bool
}

func (f *frame) objectArgument(n *jsNode) callbackObject {
	if n == nil {
		return callbackObject{}
	}

	if n.Kind == "identifier" {
		sc := f.s.owner(n)
		if sc == nil {
			return callbackObject{}
		}

		name := f.s.text(n)
		if obj, ok := f.options[callbackBinding{sc, name}]; ok {
			obj.unknown = obj.unknown || len(sc.changed[name]) > 0
			return obj
		}

		if sc.values[name] == nil {
			return callbackObject{}
		}

		n = sc.values[name]
		if len(sc.changed[name]) != 0 {
			return callbackObject{}
		}
	}

	if n.Kind == "object" {
		return callbackObject{owner: f, literal: n}
	}

	return callbackObject{}
}

func (f *frame) objectKey(actual []*jsNode, context bool) string {
	var key strings.Builder

	for i, a := range directArguments(actual) {
		if obj := f.objectArgument(a); obj.literal != nil {
			fmt.Fprintf(&key, ";object%d:%p:%t", i, obj.literal, obj.unknown)

			if context {
				fmt.Fprintf(&key, "/%p", obj.owner)
			}
		}
	}

	return key.String()
}

func (f *frame) bindOptions(fn, p *jsNode, obj callbackObject) {
	if p.Kind == "object_pattern" {
		f.bindObjectFields(p, obj)
		return
	}

	if obj.literal == nil {
		return
	}

	if f.options == nil {
		f.options = map[callbackBinding]callbackObject{}
	}

	f.options[callbackBinding{f.s.scopes[fn], f.s.text(p)}] = obj
}

func (f *frame) destructureCallbacks(pattern, expr *jsNode) {
	if pattern == nil || pattern.Kind != "object_pattern" {
		return
	}

	f.bindObjectFields(pattern, f.objectArgument(expr))
}

func (f *frame) bindObjectFields(pattern *jsNode, obj callbackObject) {
	for _, p := range jsArgs(pattern) {
		name, key := p, f.s.text(p)
		switch p.Kind {
		case "shorthand_property_identifier_pattern":
		case "pair_pattern":
			name, key = p.Child("value"), f.s.key(p.Child("key"))
			if name == nil || name.Kind != "identifier" {
				continue
			}
		default:
			continue
		}

		cb := obj.field(key)

		f.s.indexMutations()

		if f.s.mutations[key] || f.s.mutations["*"] {
			cb.unknown = true
			cb.undefined = true
		}

		f.callbacks[callbackBinding{f.s.scopes[p], f.s.text(name)}] = cb
	}
}

func (o callbackObject) field(key string) callback {
	uncertain := callback{unknown: true, undefined: true}
	if o.literal == nil {
		return uncertain
	}

	f := o.owner
	result := uncertain

	for _, p := range jsArgs(o.literal) {
		if !f.s.step() {
			return result.merge(uncertain)
		}

		name := f.s.assignedKey(p)
		if name == "" || name == "__proto__" {
			result = result.merge(uncertain)
			continue
		}

		if name != key {
			continue
		}

		switch p.Kind {
		case "pair":
			result = f.resolveCallback(p.Child("value"), 0)
		case "shorthand_property_identifier":
			result = f.resolveCallback(p, 0)
		case "method_definition":
			result = f.resolveCallback(p, 0)
		default:
			result = uncertain
		}
	}

	if o.unknown || f.s.overridden(o.literal, key) {
		result = result.merge(uncertain)
	}

	return result
}

func (s *script) indexObjectBinding(n *jsNode, sc *scope) {
	if n.Kind == "pair_pattern" {
		n = n.Child("value")
		if n == nil || n.Kind != "identifier" {
			return
		}
	}

	if !s.targets[n] {
		sc.values[s.text(n)] = nil
	}
}

func (f *frame) objectKeys(key visit, actual []*jsNode) (visit, visit) {
	memo := key
	if f != nil {
		key.args += f.objectKey(actual, false)
		memo.args += f.objectKey(actual, true)
	}

	return key, memo
}

func callbackOptions(f, parent *frame, direct []*jsNode, i int, fallback *jsNode, cb callback) callbackObject {
	if cb.undefined && fallback != nil {
		obj := f.objectArgument(fallback)
		obj.unknown = obj.unknown || cb.unknown || cb.invalid || len(cb.targets) > 0

		return obj
	}

	if parent != nil && i < len(direct) {
		return parent.objectArgument(direct[i])
	}

	return callbackObject{}
}
