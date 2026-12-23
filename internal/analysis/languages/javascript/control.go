package javascript

import "github.com/skarm/scout/internal/syntax/scriptsyntax"

// Expressions producing an iterable can carry origins even if the exact
// positions are unavailable. Keep each binding local to its lexical scope.
func (w *scriptWalk) bindElements(pattern *scriptsyntax.Node, v scriptValue, s *scriptScope, depth int, declare bool) {
	if !w.chargeOperations(depth, len(pattern.Children)) {
		return
	}

	for _, child := range pattern.Children {
		switch child.Kind {
		case scriptsyntax.KindIdentifier:
			w.bind(child, scriptValue{secret: v.secret, dynamic: true, projected: true}, s, declare)
		case scriptsyntax.KindObjectPattern:
			w.bind(child, scriptValue{secret: v.secret, dynamic: true}, s, declare)
		case "[", "]", scriptsyntax.KindComma, scriptsyntax.KindComment:
		default:
			w.shadowPattern(child, s, declare, depth+1)
		}
	}
}

func (w *scriptWalk) control(n *scriptsyntax.Node, s *scriptScope, depth int) {
	if n.Kind == scriptsyntax.KindForStatement {
		init, _ := n.ForParts()
		if init != nil && init.Kind == scriptsyntax.KindLexicalDeclaration {
			s = newScriptScope(s)
		}

		w.statement(init, s, depth+1)
	}

	entry, branch := w.cloneScope(s), w.cloneScope(s)
	if w.err != nil {
		return
	}

	local := newScriptScope(branch)

	switch n.Kind {
	case scriptsyntax.KindTryStatement:
		w.tryBranches(n, s, entry, branch, local, depth)
	case scriptsyntax.KindSwitchStatement:
		w.expr(n.Child(scriptsyntax.FieldValue), s, depth+1)

		if body := n.Child(scriptsyntax.FieldBody); body != nil {
			for _, part := range body.Children {
				w.joinScopes(branch, branch, entry)

				for _, statement := range part.Children {
					w.statement(statement, local, depth+1)
				}

				w.joinScopes(s, s, branch)
			}
		}
	default:
		w.loop(n, s, entry, depth)
	}
}

type scriptSite struct {
	id   string
	node *scriptsyntax.Node
}

func emptyArray(n *scriptsyntax.Node) bool {
	if n.Kind != scriptsyntax.KindArray {
		return false
	}

	for _, c := range n.Children {
		switch c.Kind {
		case "[", "]", scriptsyntax.KindComment:
		default:
			return false
		}
	}

	return true
}

func (w *scriptWalk) loop(n *scriptsyntax.Node, s, entry *scriptScope, depth int) {
	// Iteration joins are monotone over tracked bindings. Revisit the body
	// whenever a back edge changes the state visible at the next entry.
	for w.err == nil {
		branch := w.cloneScope(entry)
		if w.err != nil {
			return
		}

		local := newScriptScope(branch)
		w.loopBody(n, local, depth)
		w.joinScopes(s, entry, branch)

		if w.sameScope(s, entry) {
			return
		}

		entry = w.cloneScope(s)
	}
}

func (w *scriptWalk) sameScope(a, b *scriptScope) bool {
	for ; a != nil && b != nil; a, b = a.parent, b.parent {
		if !w.chargeOperations(0, len(a.values)+1) {
			return false
		}

		for key, v := range a.values {
			if v != b.values[key] {
				return false
			}
		}
	}

	return a == b
}

func (w *scriptWalk) loopBody(n *scriptsyntax.Node, local *scriptScope, depth int) {
	if n.Kind == scriptsyntax.KindForStatement {
		_, steps := n.ForParts()
		for _, step := range steps {
			if step != nil && !w.statement(step, local, depth+1) {
				break
			}
		}

		return
	}

	if n.Kind != scriptsyntax.KindForInStatement {
		for _, part := range n.Children {
			w.statement(part, local, depth+1)
		}

		return
	}

	v := w.expr(n.Child(scriptsyntax.FieldRight), local, depth+1)
	if n.IteratesKeys() {
		v = scriptValue{stringValue: true}
	}

	target := n.Child(scriptsyntax.FieldLeft)
	kind := n.Child(scriptsyntax.FieldKind)

	declare := kind != nil && kind.Kind != scriptsyntax.KindVar
	if target != nil && target.Kind == scriptsyntax.KindArrayPattern {
		w.bindElements(target, v, local, depth+1, declare)
	} else {
		w.bind(target, scriptValue{secret: v.secret, dynamic: true}, local, declare)
	}

	w.statement(n.Child(scriptsyntax.FieldBody), local, depth+1)
}

func (w *scriptWalk) tryBranches(n *scriptsyntax.Node, s, entry, branch, local *scriptScope, depth int) {
	outer := w.thrown

	var thrown scriptValue

	for _, part := range n.Children {
		if part.Kind == scriptsyntax.KindCatchClause {
			w.thrown = &thrown
			break
		}
	}

	w.statement(n.Child(scriptsyntax.FieldBody), local, depth+1)
	w.thrown = outer
	w.joinScopes(s, branch, branch)

	for _, part := range n.Children {
		switch part.Kind {
		case scriptsyntax.KindCatchClause:
			handler := w.cloneScope(entry)
			if w.err != nil {
				return
			}

			w.joinScopes(handler, entry, branch)
			caught := newScriptScope(handler)
			w.bind(part.Child(scriptsyntax.FieldParameter), thrown, caught, true)
			w.statement(part.Child(scriptsyntax.FieldBody), caught, depth+1)
			w.joinScopes(s, branch, handler)
		case "finally_clause":
			w.statement(part.Child(scriptsyntax.FieldBody), s, depth+1)
		}
	}
}

func (w *scriptWalk) classExpression(n *scriptsyntax.Node, s *scriptScope, depth int) scriptValue {
	outer := w.arrays

	w.arrays = map[string]bool{}
	defer func() { w.arrays = outer }()

	if body := n.Child(scriptsyntax.FieldBody); body != nil && w.chargeOperations(depth, len(body.Children)) {
		for _, part := range body.Children {
			value := part.Child(scriptsyntax.FieldValue)
			if value != nil && value.Kind == scriptsyntax.KindArray {
				key := part.Child(scriptsyntax.FieldName)
				if key == nil {
					key = part.Child(scriptsyntax.FieldProperty)
				}

				if key != nil {
					w.arrays[w.text(key)] = true
				}
			}
		}
	}

	for _, part := range n.Children {
		w.expr(part, s, depth+1)
	}

	return scriptValue{}
}
