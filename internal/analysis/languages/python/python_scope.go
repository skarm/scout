// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES.
// SPDX-License-Identifier: Apache-2.0
// Modified bounded, non-executing Python analysis.

package python

import (
	"maps"
	"strings"

	"github.com/skarm/scout/internal/syntax/frontend"
)

type (
	pyMapping struct{ entries map[string]pyValue }
	// Class/function identities are immutable. Their reachable mutable values
	// belong to an exploration, shared by real scopes and copied by forks.
	pyObjectStore struct {
		classes  map[*pyClass]map[string]pyValue
		defaults map[*pyFunction]map[string]pyValue
		revision int
	}
	pyState struct {
		names           map[string]pyValue
		blockedBuiltins bool
		parent, global  *pyState
		locals          map[string]bool
		declarations    map[string]string
		forks           map[*pyState]*pyState
		objects         *pyObjectStore
	}
)

func newPyState() *pyState {
	s := &pyState{
		names:        map[string]pyValue{},
		locals:       map[string]bool{},
		declarations: map[string]string{},
		objects: &pyObjectStore{
			classes:  map[*pyClass]map[string]pyValue{},
			defaults: map[*pyFunction]map[string]pyValue{},
		},
	}
	s.global = s

	return s
}

func (s *pyState) cloneWithin(work *pyStateWork) *pyState {
	r := newPyState()
	r.blockedBuiltins = s.blockedBuiltins

	r.parent, r.global, r.forks, r.objects = s.parent, s.global, s.forks, s.objects
	copyPyEntries(r.locals, s.locals, work)

	copyPyEntries(r.declarations, s.declarations, work)

	copyPyEntries(r.names, s.names, work)

	return r
}

func (s *pyState) scope() *pyState {
	r := newPyState()
	r.parent, r.global, r.forks, r.objects = s, s.global, s.forks, s.objects
	r.blockedBuiltins = s.blockedBuiltins

	return r
}

func (s *pyState) defaultsFor(function *pyFunction) map[string]pyValue {
	if defaults, ok := s.objects.defaults[function]; ok {
		return defaults
	}

	return function.defaults
}

func (s *pyState) owner(name string) *pyState {
	if s.declarations[name] == "global" {
		return s.global
	}

	if s.declarations[name] == "nonlocal" {
		for p := s.parent; p != nil && p.parent != nil; p = p.parent {
			if p.locals[name] && p.declarations[name] == "" {
				return p
			}
		}
	}

	if s.parent != nil && !s.locals[name] {
		return s.parent.owner(name)
	}

	return s
}

func (s *pyState) lookup(name string) (pyValue, bool) {
	v, ok := s.owner(name).names[name]
	return v, ok
}

func (s *pyState) set(name string, v pyValue) {
	if s.declarations[name] == "" {
		s.locals[name] = true
	}

	s.owner(name).names[name] = v
}

func (s *pyState) resolve(name string) string {
	if v, ok := s.lookup(name); ok {
		return v.symbol()
	}

	if s.blockedBuiltins || s.owner(name).blockedBuiltins {
		return ""
	}

	switch name {
	case "exec", "eval", "compile", "__import__", "getattr", "vars", "input", "open", "str", "bytes", "bytearray", "repr", "dict", "list", "tuple", "set", "len", "print", "staticmethod", "classmethod", "object", "super", "Exception", "BaseException":
		return name
	}

	return ""
}

func (s *pyState) prebindName(name string) {
	if s.declarations[name] == "" {
		s.set(name, pyValue{})
	}
}

func (w *pyWalker) assign(target *frontend.Node, v pyValue, s *pyState, statement *frontend.Node) {
	if target == nil {
		return
	}

	switch target.Kind() {
	case frontend.Name:
		s.set(target.String(frontend.ID), transformed(v, statement))
	case frontend.Attribute:
		base := w.expr(target.Child(frontend.FieldValue), s, 0)
		storeAttribute(base, target.String(frontend.Attr), v, s, statement)
	case frontend.Subscript:
		base := w.expr(target.Child(frontend.FieldValue), s, 0)
		index := w.expr(target.Child(frontend.Slice), s, 0)
		w.storeSubscript(target, base, index, v, statement)
	case frontend.Tuple, frontend.List:
		w.assignSequence(target, v, s, statement)
	case frontend.Starred:
		// The target is local even when the collected remainder is not modeled.
		// Never alias it to the scalar value at the star's positional index.
		w.limited = true
		w.assign(target.Child(frontend.FieldValue), pyValue{}, s, statement)
	default:
		return
	}
}

func storeAttribute(base pyValue, name string, v pyValue, s *pyState, statement *frontend.Node) {
	if instance := base.instance(); instance != nil {
		instance.fields[name] = transformed(v, statement)
	}

	if class := base.class(); class != nil {
		attrs := s.objects.classes[class]
		if attrs == nil {
			attrs = maps.Clone(class.attrs)
			s.objects.classes[class] = attrs
		}

		attrs[name] = transformed(v, statement)
	}
}

func (w *pyWalker) storeSubscript(target *frontend.Node, base, index, v pyValue, statement *frontend.Node) {
	if mapping := base.mapping(); mapping != nil {
		if key, ok := reflectionKey(index, target.Child(frontend.Slice)); ok {
			if _, present := mapping.entries[key]; !present && len(mapping.entries) >= maxDictionaryEntries {
				w.limited = true
				return
			}

			mapping.entries[key] = transformed(v, statement)
		} else if len(mapping.entries) < maxDictionaryEntries && v.meaning == nil {
			// A dynamic string key may overwrite any existing entry. Keep the
			// union of possible origins and invalidate exact identities.
			for k, previous := range mapping.entries {
				if !w.chargeState() {
					return
				}

				if previous.function() != nil || previous.symbol() != "" {
					w.limited = true
				}

				mapping.entries[k] = joinPy(previous, v)
			}

			mapping.entries[unknownMappingKey] = joinPy(mapping.entries[unknownMappingKey], v)
		} else {
			w.limited = true
		}
	}
}

// Invalid UTF-8 cannot collide with a decoded Python string.
const unknownMappingKey = "\xff"

func splitResult(n *frontend.Node) bool {
	if n.Kind() != frontend.Call {
		return false
	}

	f := n.Child(frontend.Func)

	return f.Kind() == frontend.Attribute && (f.String(frontend.Attr) == "split" || f.String(frontend.Attr) == "rsplit")
}

func (w *pyWalker) assignSequence(target *frontend.Node, v pyValue, s *pyState, statement *frontend.Node) {
	items := target.List(frontend.Elts)
	for i, n := range items {
		item := joinPy(v)
		if len(items) == len(v.elements()) && len(items) <= maxSequenceItems {
			item = v.elements()[i]
		} else if splitResult(statement.Child(frontend.FieldValue)) {
			receiver := statement.Child(frontend.FieldValue).Child(frontend.Func).Child(frontend.FieldValue)
			if receiver.Kind() != frontend.Constant {
				item.meaning = pyUnresolvedItem{}
			}
		} else if statement.Kind() != frontend.For && statement.Kind() != frontend.AsyncFor {
			call := statement.Child(frontend.FieldValue)
			if call.Kind() == frontend.Call && call.Child(frontend.Func).Kind() == frontend.Name && len(w.frames) == 1 && len(v.elements()) == 0 {
				name := call.Child(frontend.Func).String(frontend.ID)

				if w.projections == nil {
					w.projections = map[string]int{}
				}

				if width, ok := w.projections[name]; ok && width != len(items) {
					w.limited = true
				}

				w.projections[name] = len(items)
			} else {
				w.limited = true
			}
		}

		w.assign(n, item, s, statement)
	}
}

func (w *pyWalker) definitionAnnotations(args, returns *frontend.Node, s *pyState, depth int) {
	if args != nil {
		for _, key := range []frontend.FieldKind{frontend.Posonlyargs, frontend.Args, frontend.KWOnlyargs} {
			for _, a := range args.List(key) {
				w.annotation(a.Child(frontend.Annotation), s, depth+1)
			}
		}

		for _, key := range []frontend.FieldKind{frontend.Vararg, frontend.Kwarg} {
			w.annotation(args.Child(key).Child(frontend.Annotation), s, depth+1)
		}
	}

	w.annotation(returns, s, depth+1)
}

func (w *pyWalker) annotation(n *frontend.Node, s *pyState, depth int) {
	if n != nil {
		w.expr(n, w.forkState(s), depth)
	}
}

func (w *pyWalker) bindArgs(args *frontend.Node, s *pyState) {
	if args == nil {
		return
	}

	for _, k := range []frontend.FieldKind{frontend.Posonlyargs, frontend.Args, frontend.KWOnlyargs} {
		for _, arg := range args.List(k) {
			s.set(arg.String(frontend.FieldArg), pyValue{})
		}
	}

	for _, k := range []frontend.FieldKind{frontend.Vararg, frontend.Kwarg} {
		if n := args.Child(k); n != nil {
			s.set(n.String(frontend.FieldArg), pyValue{})
		}
	}
}

// Python local declarations shadow outer bindings throughout their scope, even
// before their first assignment. This prevents treating a local exec as builtins.exec.
func (w *pyWalker) prebind(nodes []*frontend.Node, s *pyState) bool {
	w.prebindDeclarations(nodes, s)
	w.prebindNames(nodes, s)

	return w.err == nil && !w.truncated && !w.facts.exhausted()
}

func (w *pyWalker) prebindDeclarations(nodes []*frontend.Node, s *pyState) {
	for _, n := range nodes {
		if n == nil || pyDefinesScope(n) {
			continue
		}

		if !w.charge(0) {
			return
		}

		w.prebindDeclaration(n, s)

		for _, body := range pyScopeBodies(n) {
			w.prebindDeclarations(body, s)
		}
	}
}

func (w *pyWalker) prebindDeclaration(n *frontend.Node, s *pyState) {
	if n.Kind() != frontend.Global && n.Kind() != frontend.Nonlocal {
		return
	}

	names, ok := n.Field(frontend.Names).Strings()
	if !ok {
		w.limited = true
		return
	}

	for _, name := range names {
		s.declarations[name] = strings.ToLower(n.Kind().String())
	}
}

func (w *pyWalker) prebindNames(nodes []*frontend.Node, s *pyState) {
	for _, n := range nodes {
		if n == nil {
			continue
		}

		if !w.charge(0) {
			return
		}

		if pyDefinesScope(n) {
			s.prebindName(n.String(frontend.FieldName))
			w.prebindDefinitionExpressions(n, s)

			continue
		}

		if n.Kind() == frontend.Lambda {
			w.prebindDefaults(n.Child(frontend.Args), s)
			continue
		}

		w.prebindStatement(n, s)
		// Named expressions bind the enclosing function, including inside
		// comprehensions. Their iteration targets belong to the comprehension.
		w.prebindNames(n.Children(), s)
	}
}

func (w *pyWalker) prebindDefinitionExpressions(n *frontend.Node, s *pyState) {
	// These expressions execute in the defining scope; the nested body does not.
	for _, field := range []frontend.FieldKind{frontend.DecoratorList, frontend.Bases, frontend.Keywords} {
		w.prebindNames(n.List(field), s)
	}

	w.prebindDefaults(n.Child(frontend.Args), s)
}

func (w *pyWalker) prebindDefaults(args *frontend.Node, s *pyState) {
	w.prebindNames(args.List(frontend.Defaults), s)
	w.prebindNames(args.List(frontend.KWDefaults), s)
}

func (w *pyWalker) prebindStatement(n *frontend.Node, s *pyState) {
	switch n.Kind() {
	case frontend.Assign, frontend.Delete:
		for _, v := range n.List(frontend.Targets) {
			w.prebindTarget(v, s)
		}
	case frontend.AnnAssign, frontend.AugAssign, frontend.For, frontend.AsyncFor, frontend.NamedExpr:
		w.prebindTarget(n.Child(frontend.Target), s)
	case frontend.With, frontend.AsyncWith:
		for _, item := range n.List(frontend.Items) {
			w.prebindTarget(item.Child(frontend.OptionalVars), s)
		}
	case frontend.Import, frontend.ImportFrom:
		for _, alias := range n.List(frontend.Names) {
			s.prebindName(pyAliasName(alias))
		}
	case frontend.Try, frontend.TryStar:
		for _, handler := range n.List(frontend.Handlers) {
			if name := handler.String(frontend.FieldName); name != "" {
				s.prebindName(name)
			}
		}
	default:
		return
	}
}

func (w *pyWalker) prebindTarget(n *frontend.Node, s *pyState) {
	if n == nil {
		return
	}

	if n.Kind() == frontend.Name {
		if s.declarations[n.String(frontend.ID)] == "" {
			s.set(n.String(frontend.ID), pyValue{})
		}

		return
	}

	if n.Kind() == frontend.Tuple || n.Kind() == frontend.List {
		for _, x := range n.List(frontend.Elts) {
			w.prebindTarget(x, s)
		}
	}

	if n.Kind() == frontend.Starred {
		w.prebindTarget(n.Child(frontend.FieldValue), s)
	}
}

func pyDefinesScope(n *frontend.Node) bool {
	switch n.Kind() {
	case frontend.FunctionDef, frontend.AsyncFunctionDef, frontend.ClassDef:
		return true
	default:
		return false
	}
}

func pyScopeBodies(n *frontend.Node) [][]*frontend.Node {
	handlers := n.List(frontend.Handlers)
	bodies := make([][]*frontend.Node, 0, 3+len(handlers))

	bodies = append(bodies, n.List(frontend.Body), n.List(frontend.Orelse), n.List(frontend.Finalbody))
	for _, h := range handlers {
		bodies = append(bodies, h.List(frontend.Body))
	}

	return bodies
}

func pyAliasName(alias *frontend.Node) string {
	if name := alias.String(frontend.Asname); name != "" {
		return name
	}

	return strings.Split(alias.String(frontend.FieldName), ".")[0]
}

func mergePy(a, b *pyState, memo map[pyValuePair]pyValue) *pyState {
	return mergePyWithin(a, b, &pyMerge{values: memo})
}

func mergePyWithin(a, b *pyState, memo *pyMerge) *pyState {
	r := a.cloneWithin(memo.work)

	r.blockedBuiltins = a.blockedBuiltins || b.blockedBuiltins
	for _, k := range sortedPyKeys(a.names, memo.work) {
		if memo.work.failed() {
			return r
		}

		r.names[k] = mergePyValueMemo(a.names[k], b.names[k], 0, memo)
	}

	for _, k := range sortedPyKeys(b.names, memo.work) {
		if memo.work.failed() {
			return r
		}

		if _, ok := a.names[k]; !ok {
			r.names[k] = mergePyValueMemo(pyValue{}, b.names[k], 0, memo)
		}
	}

	r.objects = mergeObjectStores(a.objects, b.objects, memo)

	return r
}
