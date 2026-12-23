package scriptsyntax

// Flow indexes predecessors at expression granularity. A write takes effect
// after its operands. Backwards traversal stops at each reaching definition.
type Flow struct {
	reachable map[*Node]bool
	roots     []*Node
	prev      map[*Node][]*Node
	entry     map[*Node]*Node
	step      func() bool
}
type edges struct{ exit, again, fail, ret []*Node }

func NewFlow(root *Node, step func() bool) *Flow {
	start := &Node{}
	f := &Flow{prev: map[*Node][]*Node{}, entry: map[*Node]*Node{}, step: step, roots: []*Node{start}, reachable: map[*Node]bool{}}
	f.visit(root, []*Node{start}, edges{}, start)

	next := map[*Node][]*Node{}

	for n, parents := range f.prev {
		for _, p := range parents {
			next[p] = append(next[p], n)
		}
	}

	for todo := f.roots; len(todo) > 0; {
		n := todo[0]
		todo = todo[1:]

		if f.reachable[n] {
			continue
		}

		f.reachable[n] = true
		todo = append(todo, next[n]...)
	}

	return f
}

func (f *Flow) link(n *Node, from []*Node) {
	for _, v := range from {
		if !f.step() {
			return
		}

		f.prev[n] = append(f.prev[n], v)
	}
}

func (f *Flow) visit(n *Node, in []*Node, e edges, owner *Node) []*Node {
	if n == nil || !f.step() {
		return in
	}

	f.entry[n] = owner
	child := func(c *Node, prev []*Node) []*Node { return f.visit(c, prev, e, owner) }

	switch n.Kind {
	case "function_declaration", "function_expression", "arrow_function", "method_definition":
		start := &Node{}

		f.roots = append(f.roots, start)
		for _, c := range n.Children {
			f.visit(c, []*Node{start}, edges{}, start)
		}

		f.link(n, in)

		return []*Node{n}
	case "if_statement", "ternary_expression":
		cond := child(n.Child("condition"), in)
		f.link(n, child(n.Child("consequence"), cond))
		f.link(n, child(n.Child("alternative"), cond))

		return []*Node{n}
	case "binary_expression":
		lhs := child(n.Child("left"), in)
		for _, c := range n.Children {
			if c.Kind == "&&" || c.Kind == "||" || c.Kind == "??" {
				f.link(n, lhs)
			}
		}

		f.link(n, child(n.Child("right"), lhs))

		return []*Node{n}
	case "for_statement", "while_statement", "do_statement", "for_in_statement":
		return f.loop(n, in, e, owner)
	case "switch_statement":
		return f.selection(n, in, e, owner)
	case "try_statement":
		return f.protected(n, in, e, owner)
	}

	for _, c := range n.Children {
		in = child(c, in)
	}

	f.link(n, in)

	switch n.Kind {
	case "return_statement":
		f.jump(e.ret, n)
		return nil
	case "throw_statement":
		f.jump(e.fail, n)
		return nil
	case "break_statement":
		f.jump(e.exit, n)
		return nil
	case "continue_statement":
		f.jump(e.again, n)
		return nil
	case "call_expression", "new_expression", "member_expression", "subscript_expression", "await_expression":
		f.jump(e.fail, n)
	}

	return []*Node{n}
}

func (f *Flow) jump(to []*Node, n *Node) {
	for _, t := range to {
		f.link(t, []*Node{n})
	}
}

func (f *Flow) loop(n *Node, in []*Node, e edges, owner *Node) []*Node {
	head, next := &Node{}, &Node{}
	init, parts := n.ForParts()

	in = f.visit(init, in, e, owner)
	if n.Kind == "for_in_statement" {
		in = f.visit(n.Child("right"), in, e, owner)
	}

	f.link(head, in)

	e.exit = []*Node{n}
	e.again = []*Node{next}

	from := []*Node{head}
	if n.Kind != "do_statement" {
		from = f.visit(parts[0], from, e, owner)
		f.link(n, from)
	}

	f.link(next, f.visit(parts[1], from, e, owner))

	back := f.visit(parts[2], []*Node{next}, e, owner)
	if n.Kind == "do_statement" {
		back = f.visit(parts[0], back, e, owner)
		f.link(n, back)
	}

	f.link(head, back)

	return []*Node{n}
}

func (f *Flow) selection(n *Node, in []*Node, e edges, owner *Node) []*Node {
	in = f.visit(n.Child("value"), in, e, owner)
	e.exit = []*Node{n}

	var fall []*Node

	hasDefault := false

	if body := n.Child("body"); body != nil {
		for _, c := range body.Children {
			if c.Kind != "switch_case" && c.Kind != "switch_default" {
				continue
			}

			hasDefault = hasDefault || c.Kind == "switch_default"
			fall = f.visit(c, append(fall, in...), e, owner)
		}
	}

	if !hasDefault {
		f.link(n, in)
	}

	f.link(n, fall)

	return []*Node{n}
}

func (f *Flow) protected(n *Node, in []*Node, e edges, owner *Node) []*Node {
	handler, final := n.Child("handler"), n.Child("finalizer")
	inner := e

	var exits [4]*Node
	if final != nil {
		for i := range exits {
			exits[i] = &Node{}
		}

		inner = edges{[]*Node{exits[0]}, []*Node{exits[1]}, []*Node{exits[2]}, []*Node{exits[3]}}
	}

	body := inner

	caught := &Node{}
	if handler != nil {
		body.fail = []*Node{caught}
	}

	out := f.visit(n.Child("body"), in, body, owner)
	if handler != nil {
		out = append(out, f.visit(handler, []*Node{caught}, inner, owner)...)
	}

	if final != nil {
		for _, v := range exits {
			if len(f.prev[v]) > 0 {
				out = append(out, v)
			}
		}

		out = f.visit(final, out, e, owner)
		for i, dest := range [][]*Node{e.exit, e.again, e.fail, e.ret} {
			if len(f.prev[exits[i]]) > 0 {
				for _, v := range out {
					f.jump(dest, v)
				}
			}
		}
	}

	f.link(n, out)

	return []*Node{n}
}

// Reaching returns possible assignments, plus nil for the initial value.
func (f *Flow) Reaching(use *Node, writes []*Node) ([]*Node, bool) {
	targets := map[*Node]bool{}

	for _, w := range writes {
		if f.entry[w] != f.entry[use] {
			return nil, false
		}

		targets[w] = true
	}

	var out []*Node

	seen := map[*Node]bool{}
	todo := []*Node{use}
	initial := false

	for len(todo) > 0 {
		if !f.step() {
			return nil, false
		}

		i := len(todo) - 1
		n := todo[i]
		todo = todo[:i]

		if seen[n] || !f.reachable[n] {
			continue
		}

		seen[n] = true
		if targets[n] {
			out = append(out, n)
			continue
		}

		if n == f.entry[use] {
			initial = true
			continue
		}

		todo = append(todo, f.prev[n]...)
	}

	if initial {
		out = append(out, nil)
	}

	return out, len(out) > 0
}
