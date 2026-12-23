package configuration

import (
	"maps"
	"slices"
	"strings"
)

func unionOrigins(a, b string) string {
	parts := strings.Split(a+","+b, ",")
	slices.Sort(parts)

	return strings.TrimPrefix(strings.Join(slices.Compact(parts), ","), ",")
}

func (x *fsTrace) solve(h handlerLink) {
	x.returns = map[visit]string{}
	x.recursive = map[visit]bool{}

	for round := 0; round < 16; round++ {
		x.cwd = ""
		x.closed = nil
		x.directories = nil
		x.changed = false
		x.memo = map[visit]callSummary{}

		x.call(h.s, h.fn, []string{"*"}, nil, nil, nil, nil)

		if !x.changed || x.left <= 0 {
			return
		}
	}

	x.cause(h.s, h.fn, nil, "recursion_limit")
}

func (f *frame) join(before map[string]string) bool {
	changed := false

	for name, v := range before {
		merged := f.x.combine(v, f.vars[name])
		if merged != v {
			changed = true
		}

		f.vars[name] = merged
	}

	return changed
}

func (f *frame) iterate(n *jsNode) string {
	f.guards = nil
	previous := f.joining

	f.joining = true
	defer func() { f.joining = previous }()

	init, parts := n.ForParts()

	var value string
	if init != nil {
		value = f.eval(init)
	}

	if n.Kind == "for_in_statement" {
		right := f.eval(n.Child("right"))
		if n.IteratesKeys() {
			f.cause(n, "enumerated_keys")
		}

		f.assign(n.Child("left"), right)
	}

	for round := 0; round < 16; round++ {
		before := maps.Clone(f.vars)

		var oldFields map[string]string
		if f.instance != nil {
			oldFields = maps.Clone(f.instance.fields)
		}

		if n.Kind != "do_statement" {
			value = f.x.combine(value, f.eval(parts[0]))
		}

		value = f.x.combine(value, f.eval(parts[1]), f.eval(parts[2]))
		if n.Kind == "do_statement" {
			value = f.x.combine(value, f.eval(parts[0]))
		}

		fieldsChanged := f.instance != nil && !maps.Equal(oldFields, f.instance.fields)

		f.guards = nil
		if !f.join(before) && !fieldsChanged || f.x.left <= 0 {
			return value
		}
	}

	f.cause(n, "loop_limit")

	return value
}

func (f *frame) alternate(n *jsNode) string {
	previous := f.joining

	f.joining = true
	defer func() { f.joining = previous }()

	f.guards = nil
	before := maps.Clone(f.vars)

	var value string

	for _, c := range n.Children {
		if c.Kind == "catch_clause" {
			f.join(before)
		}

		value = f.x.combine(value, f.eval(c))
		if c.Kind != "finally_clause" {
			f.join(before)
		}
	}

	f.guards = nil

	return value
}
