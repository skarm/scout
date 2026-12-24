package configuration

import (
	"slices"

	"github.com/skarm/scout/report"
)

func (s *script) possibleWrites(use, initial *jsNode, writes []*jsNode) ([]*jsNode, bool) {
	sc := s.scopes[use]
	if sc == nil {
		return nil, false
	}

	if initial == nil && len(writes) == 1 && s.scopes[writes[0]] != nil && s.guardedInitialization(use, writes[0]) {
		return []*jsNode{writes[0]}, true
	}

	for _, w := range writes {
		if s.scopes[w] == nil || !s.step() {
			return nil, false
		}

		if sc.boundary != s.scopes[w].boundary {
			if len(writes) > 64 {
				s.gap(use, "capture_limit")
				return nil, false
			}

			s.capture(use, initial, writes)

			if initial == nil && len(writes) == 1 && s.initializedBeforeCapture(use, sc.boundary, w) {
				return []*jsNode{w}, true
			}

			return append([]*jsNode{nil}, writes...), true
		}
	}

	// Lexical writes and the graph are immutable once indexing is complete.
	// definitions rewrites its result in place, so never expose cached storage.
	if cached, ok := s.reachingCache[use]; ok {
		return slices.Clone(cached), true
	}

	defs, ok := s.flow.Reaching(use, writes)
	if ok {
		if s.reachingCache == nil {
			s.reachingCache = map[*jsNode][]*jsNode{}
		}

		s.reachingCache[use] = slices.Clone(defs)
	}

	return defs, ok
}

func (s *script) capture(use, initial *jsNode, writes []*jsNode) {
	if s.recorded == nil {
		s.recorded = map[*jsNode]bool{}
	}

	if s.recorded[use] {
		return
	}

	s.recorded[use] = true
	if len(s.r.captures) >= 512 {
		s.gap(use, "capture_limit")
		return
	}

	c := report.CapturedBinding{Use: s.ref(use)}
	if initial != nil {
		ref := s.ref(initial)
		c.Initial = &ref
		c.States = append(c.States, s.captureState(initial))
	}

	for _, w := range writes {
		c.Writes = append(c.Writes, s.ref(w))
		if value := w.Child("right"); value != nil {
			c.States = append(c.States, s.captureState(value))
		}
	}

	s.r.captures = append(s.r.captures, c)
}

func (s *script) nested(fn *jsNode) bool {
	sc := s.scopes[fn]
	return sc != nil && sc.parent != nil && sc.parent.boundary != s.root
}

func (f *frame) propagate(parent *frame, fn *jsNode) {
	sc := f.s.scopes[fn]
	if sc == nil {
		return
	}

	for name, old := range parent.vars {
		if !f.s.step() {
			return
		}

		if old == f.vars[name] {
			continue
		}

		for outer := sc.parent; outer != nil; outer = outer.parent {
			if _, ok := outer.values[name]; ok {
				for _, w := range outer.changed[name] {
					if !f.s.step() {
						return
					}

					if target := f.s.scopes[w]; target != nil && target.boundary == fn {
						parent.vars[name] = f.x.combine(old, f.vars[name])
						break
					}
				}

				break
			}
		}
	}
}

func (s *script) allArrays(n *jsNode) bool {
	owner := s.owner(n)
	if owner == nil || owner.values[s.text(n)] == nil || owner.values[s.text(n)].Kind != "array" || len(owner.changed[s.text(n)]) == 0 {
		return false
	}

	a := s.choices(n)
	if a.unknown || len(a.nodes) == 0 {
		return false
	}

	for _, v := range a.nodes {
		if v.Kind != "array" {
			return false
		}
	}

	return true
}

func emptyLiteral(n *jsNode) bool {
	for _, child := range n.Children {
		switch child.Kind {
		case "[", "]", "comment":
		default:
			return false
		}
	}

	return true
}

func (s *script) captureState(v *jsNode) report.CapturedState {
	state := report.CapturedState{Value: s.ref(v), Kind: v.Kind, EmptyArray: v.Kind == "array" && emptyLiteral(v)}

	sc := s.scopes[v]
	if sc == nil {
		return state
	}

	for n := sc.boundary; n != nil && n != v; {
		var next *jsNode

		for _, c := range n.Children {
			if !s.step() {
				return state
			}

			if c.Start <= v.Start && c.End >= v.End {
				next = c
				break
			}
		}

		if next != nil && n.Kind == "if_statement" && (next.Field == "consequence" || next.Field == "alternative") {
			if cond := n.Child("condition"); cond != nil {
				state.Branches = append(state.Branches, s.ref(cond))
				state.Else = append(state.Else, next.Field == "alternative")
			}
		}

		n = next
	}

	return state
}
