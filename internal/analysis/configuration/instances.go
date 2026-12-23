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
