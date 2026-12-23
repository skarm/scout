package bundle

import (
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/report"
)

func pyAssignment(n *frontend.Node) (string, *frontend.Node) {
	if n.Kind() != frontend.Assign || len(n.List(frontend.Targets)) != 1 {
		return "", nil
	}

	return n.List(frontend.Targets)[0].String(frontend.ID), n.Child(frontend.FieldValue)
}

func qualified(n *frontend.Node) string {
	var parts string

	for depth := 0; depth < 6; depth++ {
		if n.Kind() == frontend.Name {
			return n.String(frontend.ID) + parts
		}

		if n.Kind() != frontend.Attribute {
			return ""
		}

		parts = "." + n.String(frontend.Attr) + parts
		n = n.Child(frontend.FieldValue)
	}

	return ""
}

func callArgs(n *frontend.Node, name string, count int) []*frontend.Node {
	if n.Kind() != frontend.Call || qualified(n.Child(frontend.Func)) != name || len(n.List(frontend.Args)) != count || len(n.List(frontend.Keywords)) != 0 {
		return nil
	}

	return n.List(frontend.Args)
}

func rejection(loop *frontend.Node) (test, fail *frontend.Node, positive bool) {
	body := loop.List(frontend.Body)
	if len(loop.List(frontend.Orelse)) > 0 || len(body) < 2 || body[1].Kind() != frontend.If {
		return nil, nil, false
	}

	branch := body[1]

	yes, no := branch.List(frontend.Body), branch.List(frontend.Orelse)
	if len(yes) != 1 {
		return nil, nil, false
	}

	test = branch.Child(frontend.Test)
	if len(body) == 2 && yes[0].Kind() == frontend.Raise && len(no) == 0 {
		return test, yes[0], false
	}

	if yes[0].Kind() != frontend.Continue {
		return nil, nil, false
	}

	if len(body) == 3 && body[2].Kind() == frontend.Raise && len(no) == 0 {
		return test, body[2], true
	}

	if len(body) == 2 && len(no) == 1 && no[0].Kind() == frontend.Raise {
		return test, no[0], true
	}

	return nil, nil, false
}

func (b *bundleAnalysis) archivePreflight(p *bundleProgram, loc report.SourceRef, previous, loop *frontend.Node, archive, dest, member string) {
	test, fail, positive := rejection(loop)
	if test == nil {
		return
	}

	root, init := pyAssignment(previous)
	item, value := pyAssignment(loop.List(frontend.Body)[0])

	names := map[string]bool{archive: true, dest: true, member: true, root: true, item: true}
	if len(names) != 5 || names[""] {
		return
	}

	start := callArgs(init, "os.path.realpath", 1)

	resolved := callArgs(value, "os.path.realpath", 1)
	if start == nil || qualified(start[0]) != dest || resolved == nil {
		return
	}

	join := callArgs(resolved[0], "os.path.join", 2)
	if join == nil || qualified(join[0]) != dest || !enumeratedMember(loop, archive, member, qualified(join[1])) {
		return
	}

	boundary := prefixBoundary(test, item, root, positive)
	if boundary == "" {
		return
	}

	a, c := b.newNode(p, test.Start, test.End), b.newNode(p, fail.Start, fail.End)
	if a == nil || c == nil {
		return
	}

	if b.python.preflight == nil {
		b.python.preflight = map[report.SourceRef]*report.ArchivePreflight{}
	}

	b.python.preflight[loc] = &report.ArchivePreflight{SyntaxOnly: true, Loop: b.python.checks[loc], Predicate: b.refNode(p, a), Rejection: b.refNode(p, c), Boundary: boundary}
}

func prefixBoundary(test *frontend.Node, item, root string, positive bool) string {
	if !positive {
		if test.Kind() != frontend.UnaryOp || test.String(frontend.Op) != frontend.OpNot {
			return ""
		}

		test = test.Child(frontend.Operand)
	}

	if test.Kind() == frontend.BoolOp && test.String(frontend.Op) == frontend.OpOr && len(test.List(frontend.Values)) == 2 {
		left, right := test.List(frontend.Values)[0], test.List(frontend.Values)[1]
		if left.Kind() != frontend.Compare || left.String(frontend.Op) != "==" || qualified(left.Child(frontend.Left)) != item || qualified(left.Child(frontend.Right)) != root {
			return ""
		}

		test = right
	}

	args := callArgs(test, item+".startswith", 1)
	if args == nil {
		return ""
	}

	x := args[0]
	if x.Kind() == frontend.BinOp && x.String(frontend.Op) == "+" && qualified(x.Child(frontend.Left)) == root && qualified(x.Child(frontend.Right)) == "os.sep" {
		return "realpath_separator"
	}

	if qualified(x) == root {
		return "bare_prefix"
	}

	return ""
}

func enumeratedMember(loop *frontend.Node, archive, member, attribute string) bool {
	iter := loop.Child(frontend.Iter)
	if iter.Kind() != frontend.Call || len(iter.List(frontend.Args))+len(iter.List(frontend.Keywords)) != 0 {
		return false
	}

	switch qualified(iter.Child(frontend.Func)) {
	case archive + ".infolist":
		return attribute == member+".filename"
	case archive + ".getmembers":
		return attribute == member+".name"
	}

	return false
}
