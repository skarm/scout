package configuration

import (
	"slices"
	"strings"

	"github.com/skarm/scout/report"
)

func (s *script) environment(n, parent, outer *jsNode, write bool) {
	if !s.step() {
		return
	}

	if n.Kind == "identifier" || n.Kind == "shorthand_property_identifier" {
		s.observeImport(n)
		s.globalUse(n, parent, outer)

		if name := s.text(n); name == "arguments" || name == "eval" {
			s.indirectBindings = true
		}

		s.countUse(n, parent, outer)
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
			} else {
				s.r.environment = append(s.r.environment, report.SchemaField{NameSHA256: identifierHash(s.key(key)), Location: s.ref(n)})
			}
		}
	}

	for _, child := range n.Children {
		s.environment(child, n, parent, n.Kind == "assignment_expression" && child.Field == "left")
	}
}

func (f *frame) effect(n, obj *jsNode, kind, scope, op string, values []string) {
	var allocation *report.SourceRef
	if f.instance != nil && scope == "instance" {
		allocation = &f.instance.allocation
	}

	f.effectAt(n, obj, kind, scope, op, values, allocation)
}

func (f *frame) effectAt(n, obj *jsNode, kind, scope, op string, values []string, allocation *report.SourceRef) {
	f.x.activity++
	if len(f.x.tool.Effects) >= 128 {
		f.cause(n, "effect_limit")
		return
	}

	v := f.x.combine(values...)
	ids, _, _ := f.x.sources(v)

	e := report.StateEffect{Negated: slices.Clone(f.negated), Location: f.s.ref(n), Kind: kind, Scope: scope, Operation: op, Conditions: slices.Clone(f.conditions), Parameters: ids, WholeInput: slices.Contains(strings.Split(v, ","), "*")}

	if allocation != nil {
		r := *allocation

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

		if scope == "instance" {
			if idx := f.stateIndex(n); idx != nil {
				key := f.s.ref(idx)
				e.Index = &key
			}
		}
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
	if method == "exit" && s.builtinGlobal(receiver) == "process" && !s.overridden(receiver, method) {
		f.effect(n, receiver, "process", "process", method, values)
		return
	}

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
			f.retainElements(root, method, values)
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
	case "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression":
		return f.stateRoot(firstJS(n), depth+1)
	case "member_expression", "subscript_expression":
		obj := fieldExpr(n.Child("object"))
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

// Record the call syntax separately from proof of the receiver's contract.
// In particular a slice bound may come from the tool even when the data
// being projected was loaded from an external file.
func (f *frame) observeCollection(n, fn, receiver *jsNode, values []string, v string) {
	if receiver == nil {
		return
	}

	op := f.s.text(fn.Child("property"))
	switch op {
	case "slice", "filter", "map", "some", "includes", "find", "every", "flatMap":
	default:
		return
	}

	if op == "slice" || op == "includes" {
		switch f.valueType(receiver) {
		case "string", "buffer":
			return
		}
	}

	value := f.x.combine(v, f.x.combine(values...))
	if value == "" {
		return
	}

	ids, _, _ := f.x.sources(value)

	whole := slices.Contains(strings.Split(value, ","), "*")
	if len(ids) == 0 && !whole {
		return
	}

	ref := f.s.ref(n)
	f.x.collection(report.CollectionCall{Location: ref, Receiver: f.s.ref(receiver), Operation: op, Parameters: ids, WholeInput: whole, Conditions: slices.Clone(f.conditions), Negated: slices.Clone(f.negated)})
}
