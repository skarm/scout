package configuration

import (
	"slices"
	"strings"

	"github.com/skarm/scout/report"
)

func (s *script) environment(n *jsNode, write bool) {
	if !s.step() {
		return
	}

	if !write && (n.Kind == "member_expression" || n.Kind == "subscript_expression") {
		obj := n.Child("object")
		if s.text(obj.Child("property")) == "env" && s.text(obj.Child("object")) == "process" && s.owner(obj.Child("object")) == nil {
			key := n.Child("property")
			if key == nil {
				key = n.Child("index")
				if key != nil && key.Kind != "string" {
					key = nil
				}
			}

			if key == nil || len(s.r.environment) >= 256 {
				s.gap(n, "environment_key_unknown")
				return
			}

			s.r.environment = append(s.r.environment, report.SchemaField{NameSHA256: identifierHash(s.key(key)), Location: s.ref(n)})
		}
	}

	for _, child := range n.Children {
		s.environment(child, n.Kind == "assignment_expression" && child.Field == "left")
	}
}

func (f *frame) effect(n, obj *jsNode, kind, scope, op string, values []string) {
	if len(f.x.tool.Effects) >= 128 {
		f.cause(n, "effect_limit")
		return
	}

	v := f.x.combine(values...)
	ids, _, _ := f.x.sources(v)

	e := report.StateEffect{Negated: slices.Clone(f.negated), Location: f.s.ref(n), Kind: kind, Scope: scope, Operation: op, Conditions: slices.Clone(f.conditions), Parameters: ids, WholeInput: slices.Contains(strings.Split(v, ","), "*")}
	if f.instance != nil && scope == "instance" {
		r := f.instance.allocation

		e.Allocation = &r
		if handler := f.x.tool.Handler; handler != nil && r.Path == handler.Path {
			if r.ByteStart >= handler.ByteStart && r.ByteEnd <= handler.ByteEnd {
				e.Scope = "handler_instance"
			} else {
				e.Scope = "outside_handler_source"
			}
		}
	}

	if obj != nil {
		r := f.s.ref(obj)
		e.Receiver = &r
	}

	for _, old := range f.x.tool.Effects {
		if old.Location == e.Location && old.Scope == e.Scope && old.WholeInput == e.WholeInput && slices.Equal(old.Parameters, e.Parameters) && slices.Equal(old.Conditions, e.Conditions) && slices.Equal(old.Negated, e.Negated) && (old.Allocation == e.Allocation || old.Allocation != nil && e.Allocation != nil && *old.Allocation == *e.Allocation) {
			return
		}
	}

	f.x.tool.Effects = append(f.x.tool.Effects, e)
}

func (f *frame) observeEffect(n, fn, receiver *jsNode, values []string) {
	if receiver == nil {
		return
	}

	s := f.s

	method := s.text(fn.Child("property"))
	if s.text(receiver) == "console" && s.owner(receiver) == nil {
		switch method {
		case "log", "info", "debug":
			f.effect(n, receiver, "log", "stdout", method, values)
		case "error", "warn":
			f.effect(n, receiver, "log", "stderr", method, values)
		}

		return
	}

	switch method {
	case "push", "pop", "shift", "unshift", "splice", "clear", "delete", "set", "add":
		if root := f.stateRoot(receiver, 0); root != nil {
			f.effect(n, root, "collection", "instance", method, values)
		}
	}
}

func (f *frame) stateRoot(n *jsNode, depth int) *jsNode {
	if n == nil || depth >= 16 || !f.s.step() {
		return nil
	}

	switch n.Kind {
	case "identifier":
		return f.stateRoot(f.s.resolve(n), depth+1)
	case "parenthesized_expression":
		return f.stateRoot(firstJS(n), depth+1)
	case "member_expression", "subscript_expression":
		obj := n.Child("object")
		if obj != nil && obj.Kind == "this" && f.instance != nil {
			return n
		}

		return f.stateRoot(obj, depth+1)
	}

	return nil
}

func (f *frame) observeDelete(n *jsNode) {
	if f.s.text(n.Child("operator")) != "delete" {
		return
	}

	if root := f.stateRoot(n.Child("argument"), 0); root != nil {
		f.effect(n, root, "collection", "instance", "delete", nil)
	}
}
