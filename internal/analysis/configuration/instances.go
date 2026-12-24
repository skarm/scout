package configuration

import (
	"strings"

	"github.com/skarm/scout/report"
)

type instance struct {
	allocation report.SourceRef
	module     *script
	body       *jsNode
	fields     map[string]string
}

func hasModifier(p *jsNode) bool {
	for _, c := range p.Children {
		if c.Kind == "accessibility_modifier" || c.Kind == "readonly" {
			return true
		}
	}

	return false
}

func (f *frame) assign(lhs *jsNode, value string) {
	if f.instance != nil && f.s.text(lhs.Child("object")) == "this" {
		if k := f.fieldKey(lhs); k != "" {
			if f.joining {
				value = f.x.combine(f.instance.fields[k], value)
			}

			f.instance.fields[k] = value
		}

		return
	}

	if f.joining && lhs != nil && lhs.Kind == "identifier" {
		value = f.x.combine(f.vars[f.s.text(lhs)], value)
	}

	f.bind(lhs, value)
}

func (f *frame) object(n *jsNode) *instance {
	if n.Kind == "this" {
		return f.instance
	}

	// An array literal in every reaching definition cannot be a class
	// construction. Keep distinct allocations for mutation and alias checks.
	if n.Kind == "identifier" && (f.s.allArrays(n) || f.valueType(n) == "string" || f.parameterType(n) != "") {
		return nil
	}

	v := f.s.resolve(n)
	if v != nil && (v.Kind == "required_parameter" || v.Kind == "optional_parameter") {
		f.cause(n, "parameter_receiver")

		v = v.Child("value")
	}

	if v == nil || v.Kind != "new_expression" {
		return nil
	}

	return f.construct(v)
}

func (f *frame) construct(n *jsNode) *instance {
	if obj := f.instances[n]; obj != nil {
		return obj
	}

	s := f.s

	ctor := s.resolve(n.Child("constructor"))
	if module, name, ok := strings.Cut(s.imports[ctor], "#"); ok {
		s, ctor = f.x.graph.target(s, module, name)
	}

	if ctor == nil || ctor.Kind != "class_declaration" || ctor.Child("body") == nil {
		return nil
	}

	if f.instances == nil {
		f.instances = map[*jsNode]*instance{}
	}

	obj := &instance{f.s.ref(n), s, ctor.Child("body"), map[string]string{}}
	f.instances[n] = obj

	var args []string
	for _, a := range jsArgs(n.Child("arguments")) {
		args = append(args, f.eval(a))
	}

	f.method(obj, n, "constructor", args)

	return obj
}

func (f *frame) method(obj *instance, n *jsNode, name string, args []string) string {
	for _, m := range obj.body.Children {
		f.x.left--
		if f.x.left <= 0 {
			return ""
		}

		if m.Kind != "method_definition" || obj.module.text(m.Child("name")) != name {
			continue
		}

		if staticMethod(m) {
			continue
		}

		caller := *f
		caller.instance = obj

		return caller.follow(n, obj.module, m, args)
	}

	if name != "constructor" {
		f.cause(n, "method_target")
	}

	return ""
}

func staticMethod(n *jsNode) bool {
	for _, c := range n.Children {
		if c.Kind == "static" {
			return true
		}
	}

	return false
}

func (f *frame) fieldKey(n *jsNode) string {
	if prop := n.Child("property"); prop != nil {
		return f.s.key(prop)
	}

	if index := n.Child("index"); index != nil && index.Kind == "string" {
		return f.s.key(index)
	}

	f.cause(n, "computed_field")

	return ""
}

func (f *frame) stateRootOfWrite(lhs *jsNode) *jsNode {
	if lhs == nil || lhs.Kind != "member_expression" && lhs.Kind != "subscript_expression" {
		return nil
	}

	return f.stateRoot(lhs, 0)
}

func (f *frame) stateIndex(n *jsNode) *jsNode {
	var node *jsNode

	switch n.Kind {
	case "call_expression":
		node = n.Child("function").Child("object")
	case "unary_expression", "update_expression":
		node = n.Child("argument")
	default:
		node = n.Child("left")
	}

	for depth := 0; node != nil && depth < 16; depth++ {
		node = fieldExpr(node)
		if node == nil {
			return nil
		}

		if key := node.Child("index"); key != nil {
			return key
		}

		if node.Kind == "identifier" {
			node = f.s.resolve(node)
		} else {
			node = node.Child("object")
		}
	}

	return nil
}

// Retain possible elements across removals. A prior caller may have
// populated the same collection, and the index may be data-dependent.
func (f *frame) retainElements(root *jsNode, method string, values []string) {
	switch method {
	case "add", "push", "set", "unshift", "splice":
		if method == "splice" {
			if len(values) <= 2 {
				return
			}

			values = values[2:]
		}

		key := f.fieldKey(root)
		if key != "" {
			origins := f.x.combine(values...)
			if f.x.handle(origins) {
				f.cause(root, "descriptor_projection")

				parts := strings.Split(origins, ",")
				for i, v := range parts {
					if strings.HasPrefix(v, "@") {
						parts[i] = "?" + v
					}
				}

				origins = strings.Join(parts, ",")
			}

			f.instance.fields[key] = f.x.combine(f.instance.fields[key], origins)
		}
	}
}

func (f *frame) evalWriteTarget(lhs *jsNode) {
	if lhs == nil || lhs.Kind != "member_expression" && lhs.Kind != "subscript_expression" {
		return
	}

	f.eval(lhs.Child("object"))
	f.eval(lhs.Child("index"))
}
