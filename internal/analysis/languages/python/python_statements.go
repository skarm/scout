// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES.
// SPDX-License-Identifier: Apache-2.0
// Modified bounded, non-executing Python analysis.

package python

import (
	"strings"

	"github.com/skarm/scout/internal/syntax/frontend"
)

func (w *pyWalker) block(nodes []*frontend.Node, s *pyState, depth int) {
	for _, n := range nodes {
		if n == nil || !w.charge(depth) {
			return
		}

		if !w.bindingStatement(n, s, depth) {
			return
		}
	}
}

func (w *pyWalker) bindingStatement(n *frontend.Node, s *pyState, depth int) bool {
	switch n.Kind() {
	case frontend.Global, frontend.Nonlocal:
		// Declarations were collected for the entire function before binding.
	case frontend.UnsupportedStatement:
		child := w.forkState(s)
		w.block(n.List(frontend.Body), child, depth+1)

		for name := range s.names {
			s.names[name] = pyValue{}
		}

		s.blockedBuiltins = true
	case frontend.Import:
		for _, a := range n.List(frontend.Names) {
			name := a.String(frontend.FieldName)

			key := a.String(frontend.Asname)
			if key == "" {
				key = strings.Split(name, ".")[0]
				name = key
			}

			s.set(key, namedValue(name))
		}
	case frontend.ImportFrom:
		w.importFrom(n, s)
	default:
		return w.assignmentStatement(n, s, depth)
	}

	return true
}

func (w *pyWalker) assignmentStatement(n *frontend.Node, s *pyState, depth int) bool {
	switch n.Kind() {
	case frontend.Assign:
		v := w.expr(n.Child(frontend.FieldValue), s, depth+1)
		for _, t := range n.List(frontend.Targets) {
			w.assign(t, v, s, n)
		}
	case frontend.AnnAssign:
		w.annotation(n.Child(frontend.Annotation), s, depth+1)

		if value := n.Child(frontend.FieldValue); value != nil {
			w.assign(n.Child(frontend.Target), w.expr(value, s, depth+1), s, n)
		} else {
			w.annotationTarget(n.Child(frontend.Target), s, depth)
		}
	case frontend.AugAssign:
		w.augmentedAssignment(n, s, depth+1)
	case frontend.FunctionDef, frontend.AsyncFunctionDef:
		w.functionStatement(n, s, depth)
	case frontend.ClassDef:
		w.classStatement(n, s, depth)
	default:
		return w.controlStatement(n, s, depth)
	}

	return true
}

func (w *pyWalker) augmentedAssignment(statement *frontend.Node, s *pyState, depth int) {
	target := statement.Child(frontend.Target)
	right := statement.Child(frontend.FieldValue)

	if target == nil || target.Kind() != frontend.Attribute && target.Kind() != frontend.Subscript {
		value := joinPy(w.expr(target, s, depth), w.expr(right, s, depth))
		w.assign(target, value, s, statement)

		return
	}

	if !w.charge(depth) {
		return
	}

	base := w.expr(target.Child(frontend.FieldValue), s, depth+1)
	revision := s.objects.revision

	if target.Kind() == frontend.Attribute {
		value := joinPy(readAttribute(target, base, s), w.expr(right, s, depth))
		if base.instance() != nil && s.objects.revision != revision {
			w.limited = true
			return
		}

		storeAttribute(base, target.String(frontend.Attr), value, s, statement)

		return
	}

	index := w.expr(target.Child(frontend.Slice), s, depth+1)
	value := joinPy(w.readSubscript(target, base, index), w.expr(right, s, depth))

	if base.mapping() != nil && s.objects.revision != revision {
		// Merging a branch can replace previously selected containers.
		w.limited = true
		return
	}

	w.storeSubscript(target, base, index, value, statement)
}

// An annotation without a value never writes its target. Attribute/subscript
// receivers and indices still evaluate, without a final setattr/setitem call.
func (w *pyWalker) annotationTarget(target *frontend.Node, s *pyState, depth int) {
	if target == nil {
		return
	}

	switch target.Kind() {
	case frontend.Attribute:
		w.expr(target.Child(frontend.FieldValue), s, depth+1)
	case frontend.Subscript:
		w.expr(target.Child(frontend.FieldValue), s, depth+1)
		w.expr(target.Child(frontend.Slice), s, depth+1)
	}
}

func (w *pyWalker) importFrom(n *frontend.Node, s *pyState) {
	levelValue, ok := n.Field(frontend.Level).Integer()
	if !ok || int64(int(levelValue)) != levelValue {
		w.limited = true
		return
	}

	level := int(levelValue)

	for _, a := range n.List(frontend.Names) {
		name := a.String(frontend.FieldName)

		key := a.String(frontend.Asname)
		if key == "" {
			key = name
		}

		if name == "*" {
			s.blockedBuiltins = true
			for k := range s.names {
				s.names[k] = pyValue{}
			}

			continue
		}

		if level != 0 {
			s.set(key, pyValue{})
		} else {
			s.set(key, namedValue(n.String(frontend.FieldModule)+"."+name))
		}
	}
}

func (w *pyWalker) functionStatement(n *frontend.Node, s *pyState, depth int) {
	args := n.Child(frontend.Args)
	function := w.defineFunction(n, s, depth+1)
	s.set(n.String(frontend.FieldName), functionValue(function))

	for _, tp := range n.List(frontend.TypeParams) {
		w.expr(tp, w.forkState(s), depth+1)
	}

	child := w.forkState(s).scope()
	if !w.prebind(n.List(frontend.Body), child) {
		return
	}

	w.bindArgs(args, child)

	if !w.copyDefaults(child, child.defaultsFor(function)) {
		return
	}

	frame := &pyFrame{}
	w.frames = append(w.frames, frame)
	w.block(n.List(frontend.Body), child, depth+1)

	if len(w.frames) == 1 {
		if w.returnWidths == nil {
			w.returnWidths = map[string]int{}
		}

		name := n.String(frontend.FieldName)
		width := 0

		for i, v := range frame.values {
			if i == 0 {
				width = len(v.elements())
			}

			if len(v.elements()) != width {
				width = 0
				break
			}
		}

		if _, duplicate := w.returnWidths[name]; duplicate {
			width = 0
		}

		w.returnWidths[name] = width
	}

	w.frames = w.frames[:len(w.frames)-1]
}

func (w *pyWalker) classStatement(n *frontend.Node, s *pyState, depth int) {
	for _, d := range n.List(frontend.DecoratorList) {
		w.expr(d, s, depth+1)
	}

	baseNodes := n.List(frontend.Bases)

	bases := make([]pyValue, 0, len(baseNodes))
	for _, b := range baseNodes {
		bases = append(bases, w.expr(b, s, depth+1))
	}

	for _, k := range n.List(frontend.Keywords) {
		w.expr(k.Child(frontend.FieldValue), s, depth+1)
	}

	for _, tp := range n.List(frontend.TypeParams) {
		w.expr(tp, w.forkState(s), depth+1)
	}

	w.defineClass(n, s, depth+1, bases)
}

func (w *pyWalker) controlStatement(n *frontend.Node, s *pyState, depth int) bool {
	switch n.Kind() {
	case frontend.Return:
		v := w.expr(n.Child(frontend.FieldValue), s, depth+1)
		if len(w.frames) > 0 {
			frame := w.frames[len(w.frames)-1]
			frame.values = append(frame.values, v)
		}

		return false
	case frontend.If:
		w.expr(n.Child(frontend.Test), s, depth+1)
		a, b := w.forkState(s), w.forkState(s)
		w.block(n.List(frontend.Body), a, depth+1)
		w.block(n.List(frontend.Orelse), b, depth+1)
		w.mergeBranches(s, a, b)
	case frontend.With, frontend.AsyncWith:
		w.withStatement(n, s, depth)

	case frontend.For, frontend.AsyncFor, frontend.While:
		w.loopStatement(n, s, depth)

	case frontend.Try, frontend.TryStar:
		w.tryStatement(n, s, depth)
	case frontend.Delete:
		for _, t := range n.List(frontend.Targets) {
			w.assign(t, pyValue{}, s, n)
		}
	default:
		w.expr(n, s, depth+1)
	}

	return true
}

func (w *pyWalker) tryStatement(n *frontend.Node, s *pyState, depth int) {
	a := w.forkState(s)
	w.block(n.List(frontend.Body), a, depth+1)

	var entry *pyState

	handlers := n.List(frontend.Handlers)
	if len(handlers) != 0 {
		// Exceptions can occur before or after the body changes a binding.
		entry = w.mergeStates(s, a)
	}

	w.block(n.List(frontend.Orelse), a, depth+1)

	merged := a

	if entry != nil {
		merged = w.mergeTryHandlers(handlers, entry, merged, depth)
	}

	w.mergeBranches(s, s, merged)
	w.block(n.List(frontend.Finalbody), s, depth+1)
}

func (w *pyWalker) mergeTryHandlers(handlers []*frontend.Node, entry, merged *pyState, depth int) *pyState {
	for _, h := range handlers {
		b := w.forkState(entry)
		w.expr(h.Child(frontend.Test), b, depth+1)

		name := h.String(frontend.FieldName)
		if name != "" {
			b.set(name, pyValue{})
		}

		w.block(h.List(frontend.Body), b, depth+1)

		if name != "" {
			b.set(name, pyValue{})
		}

		merged = w.mergeStates(merged, b)
	}

	return merged
}

func (w *pyWalker) loopStatement(n *frontend.Node, s *pyState, depth int) {
	iter := w.expr(n.Child(frontend.Iter), s, depth+1)
	w.expr(n.Child(frontend.Test), s, depth+1)
	a := w.forkState(s)
	w.assign(n.Child(frontend.Target), joinPy(iter), a, n)
	w.block(n.List(frontend.Body), a, depth+1)
	// Explore a second possible iteration so loop-carried sources can
	// reach earlier sinks. The parser still reports limited loop semantics.
	w.block(n.List(frontend.Body), a, depth+1)
	w.mergeBranches(s, s, a)
	w.block(n.List(frontend.Orelse), s, depth+1)
}

func (w *pyWalker) withStatement(n *frontend.Node, s *pyState, depth int) {
	for _, i := range n.List(frontend.Items) {
		v := w.expr(i.Child(frontend.ContextExpr), s, depth+1)
		w.assign(i.Child(frontend.OptionalVars), v, s, i.Child(frontend.ContextExpr))
	}

	w.block(n.List(frontend.Body), s, depth+1)
}
