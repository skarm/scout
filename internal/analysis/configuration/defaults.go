package configuration

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

type callbackBinding struct {
	scope *scope
	name  string
}
type callbackTarget struct {
	owner *frame
	fn    *jsNode
}
type callback struct {
	targets                                 []callbackTarget
	undefined, unknown, invalid, settlement bool
}

// A nil actual slice is reserved for synthetic calls whose argument list
// is supplied at runtime by a library. A direct f() has a known empty list.
func explicitArguments(n *jsNode) []*jsNode {
	args := jsArgs(n.Child("arguments"))
	if args == nil {
		return []*jsNode{}
	}

	return args
}

func parameterDefault(p *jsNode) (*jsNode, *jsNode) {
	if v := p.Child("pattern"); v != nil {
		return v, p.Child("value")
	}

	if p.Kind == "assignment_pattern" {
		return p.Child("left"), p.Child("right")
	}

	return p, nil
}

func callbackAt(i int, supplied []callback, actual, direct []*jsNode) callback {
	if i < len(supplied) {
		return supplied[i]
	}

	if actual == nil || len(actual) != len(direct) {
		return callback{unknown: true, undefined: true}
	}

	return callback{undefined: true}
}

func (f *frame) bindCallback(fn, p, fallback *jsNode, cb callback) {
	if p == nil || p.Kind != "identifier" {
		return
	}

	if fallback != nil && cb.undefined {
		cb.undefined = false
		cb = cb.merge(f.resolveCallback(fallback, 0))
	}

	f.callbacks[callbackBinding{f.s.scopes[fn], f.s.text(p)}] = cb
}

func (f *frame) callbackBinding(n *jsNode) (callback, bool) {
	if _, ok := f.parameterCallback(n); !ok {
		return callback{}, false
	}

	return f.resolveCallback(n, 0), true
}

func (f *frame) parameterCallback(n *jsNode) (callback, bool) {
	if n == nil || (n.Kind != "identifier" && n.Kind != "shorthand_property_identifier") || len(f.callbacks) == 0 {
		return callback{}, false
	}

	owner := f.s.owner(n)

	name := f.s.text(n)

	if owner == nil {
		return callback{}, false
	}

	cb, ok := f.callbacks[callbackBinding{owner, name}]

	return cb, ok
}

func (c callback) merge(other callback) callback {
	c.unknown = c.unknown || other.unknown
	c.undefined = c.undefined || other.undefined
	c.invalid = c.invalid || other.invalid
	c.settlement = c.settlement || other.settlement

	c.targets = slices.Clone(c.targets)
	for _, t := range other.targets {
		if len(c.targets) >= 64 {
			c.unknown = true
			break
		}

		if !slices.Contains(c.targets, t) {
			c.targets = append(c.targets, t)
		}
	}

	return c
}

func (f *frame) resolveCallback(n *jsNode, depth int) callback {
	unknown := callback{unknown: true, undefined: true}
	if n == nil || depth >= 32 || !f.s.step() {
		return unknown
	}

	switch n.Kind {
	case "identifier", "shorthand_property_identifier", "undefined":
		if cb, ok := f.parameterCallback(n); ok {
			return f.updatedCallback(n, cb, depth)
		}

		if f.s.text(n) == "undefined" && f.s.owner(n) == nil {
			return callback{undefined: true}
		}

		if f.s.imports[n] != "" {
			return unknown
		}

		defs, ok := f.s.definitions(n)
		if !ok || len(defs) == 0 {
			return unknown
		}

		var out callback
		for _, d := range defs {
			out = out.merge(f.resolveCallback(d, depth+1))
		}

		return out
	case "unary_expression":
		switch f.s.text(n.Child("operator")) {
		case "void":
			return callback{undefined: true}
		case "+", "-", "!", "~", "typeof", "delete":
			return callback{invalid: true}
		}
	case "ternary_expression":
		return f.resolveCallback(n.Child("consequence"), depth+1).merge(f.resolveCallback(n.Child("alternative"), depth+1))
	case "parenthesized_expression", "non_null_expression", "as_expression", "satisfies_expression":
		return f.resolveCallback(firstJS(n), depth+1)
	case "function_declaration", "function_expression", "arrow_function", "method_definition":
		return callback{targets: []callbackTarget{{f, n}}}
	case "null", "number", "string", "template_string", "regex", "true", "false", "array", "object", "new_expression":
		return callback{invalid: true}
	}

	return unknown
}

func (f *frame) updatedCallback(n *jsNode, cb callback, depth int) callback {
	sc := f.s.owner(n)
	if len(sc.changed[f.s.text(n)]) == 0 {
		return cb
	}

	defs, ok := f.s.definitions(n)
	if !ok || len(defs) == 0 {
		return cb.merge(callback{unknown: true, undefined: true})
	}

	var result callback

	for _, def := range defs {
		if def == sc.values[f.s.text(n)] {
			result = result.merge(cb)
		} else {
			result = result.merge(f.resolveCallback(def, depth+1))
		}
	}

	return result
}

func (f *frame) callbackArguments(actual []*jsNode) ([]callback, string) {
	if actual == nil {
		return nil, ";synthetic"
	}

	direct := directArguments(actual)
	result := make([]callback, len(direct))

	var key strings.Builder
	fmt.Fprintf(&key, ";argc=%d/%d", len(direct), len(actual))

	for i, a := range direct {
		cb := f.resolveCallback(a, 0)

		result[i] = cb
		if word, ok := f.literalArgument(a); ok {
			fmt.Fprintf(&key, ";literal%d=%q", i, word)
		}

		fmt.Fprintf(&key, ";%d=%s:%t:%t:%t:%t", i, f.argumentType(direct, i), cb.undefined, cb.unknown, cb.invalid, cb.settlement)

		for _, target := range cb.targets {
			fmt.Fprintf(&key, ":%p", target.fn)

			if target.fn.Kind != "function_declaration" || target.owner.s.nested(target.fn) {
				fmt.Fprintf(&key, "/%p", target.owner)
			}
		}
	}

	return result, key.String()
}

// Initializers run left to right with access to earlier parameters. When
// undefined is only one possible input, preserve the skipped path as well.
func (f *frame) defaultValue(expr *jsNode, actual string, cb callback) string {
	if !cb.unknown && !cb.invalid && !cb.settlement && len(cb.targets) == 0 {
		return f.eval(expr)
	}

	before := maps.Clone(f.vars)
	saved := f.x.forkLifecycle()

	var fields map[string]string
	if f.instance != nil {
		fields = maps.Clone(f.instance.fields)
	}

	value := f.eval(expr)
	f.join(before)
	f.x.joinLifecycle(saved)

	for name, old := range fields {
		f.instance.fields[name] = f.x.combine(f.instance.fields[name], old)
	}

	return f.x.combine(actual, value)
}
