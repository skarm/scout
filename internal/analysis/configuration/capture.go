package configuration

import "github.com/skarm/scout/report"

func (s *script) possibleWrites(use, initial *jsNode, writes []*jsNode) ([]*jsNode, bool) {
	sc := s.scopes[use]
	if sc == nil {
		return nil, false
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

			return append([]*jsNode{nil}, writes...), true
		}
	}

	return s.flow.Reaching(use, writes)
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
	}

	for _, w := range writes {
		c.Writes = append(c.Writes, s.ref(w))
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
