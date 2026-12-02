package skillworkflow

import (
	"strings"

	js "github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/internal/syntax/source"
)

func nodeRead(code string, root *js.Node, spec consumerSpec) (readContract, bool) {
	if root == nil || root.Kind != js.KindProgram {
		return readContract{}, false
	}

	p := script{text: code}

	body := scriptNodes(root, js.KindComment, js.KindHashBangLine)
	if len(body) == 0 || len(body) > 3 {
		return readContract{}, false
	}

	fs, data := "", ""

	var load *js.Node

	for _, decl := range body[:len(body)-1] {
		name, value := p.nodeBinding(decl)
		switch {
		case name == "":
			return readContract{}, false
		case fs == "" && data == "" && p.requires(value, "node:fs", "fs"):
			fs = name
		case data == "" && name != fs && p.nodeLoad(value, fs) != nil:
			data, load = name, p.nodeLoad(value, fs)
		default:
			return readContract{}, false
		}
	}

	check := body[len(body)-1]
	predicate := p.nodePredicate(check)

	args := p.memberArguments(predicate, "Object", "hasOwn", 2)
	if len(args) != 2 || args[1].Kind != js.KindString {
		return readContract{}, false
	}

	key, ok := scriptString(p.raw(args[1]))
	if !ok {
		return readContract{}, false
	}

	if data == "" {
		load = p.nodeLoad(args[0], fs)
	} else if args[0].Kind != js.KindIdentifier || p.raw(args[0]) != data {
		return readContract{}, false
	}

	reader, ok := p.nodeInput(load, spec)
	reader.key = key
	reader.span = source.Span{Start: check.Start, End: check.End}

	return reader, ok
}

func (p script) nodeBinding(decl *js.Node) (string, *js.Node) {
	if decl.Kind != js.KindLexicalDeclaration {
		return "", nil
	}

	nodes := scriptNodes(decl, js.KindComment, js.KindSemicolon)
	if len(nodes) != 2 || nodes[0].Kind != js.KindConst || nodes[1].Kind != js.KindVariableDeclarator {
		return "", nil
	}

	name := nodes[1].Child(js.FieldName)
	if name == nil || name.Kind != js.KindIdentifier {
		return "", nil
	}

	id := p.raw(name)
	switch id {
	case "require", "Object", "JSON", "process":
		return "", nil
	}

	if strings.ContainsRune(id, '\\') {
		return "", nil
	}

	return id, nodes[1].Child(js.FieldValue)
}

func (p script) nodePredicate(check *js.Node) *js.Node {
	switch check.Kind {
	case js.KindExpressionStatement:
		call := onlyScriptChild(check, js.KindComment, js.KindSemicolon)

		args := callArguments(call, 1)
		if len(args) == 1 && p.requires(call.Child(js.FieldFunction), "node:assert/strict", "assert/strict") {
			return args[0]
		}
	case js.KindIfStatement:
		condition := p.unwrap(check.Child(js.FieldCondition))
		if condition == nil || condition.Kind != js.KindUnaryExpression || check.Child(js.FieldAlternative) != nil ||
			condition.Child(js.FieldOperator) == nil || condition.Child(js.FieldOperator).Kind != js.KindBang {
			return nil
		}

		body := check.Child(js.FieldConsequence)
		if body != nil && body.Kind == js.KindStatementBlock {
			body = onlyScriptChild(body, js.KindOpenBrace, js.KindCloseBrace, js.KindComment)
		}

		if body == nil || body.Kind != js.KindExpressionStatement {
			return nil
		}

		call := onlyScriptChild(body, js.KindComment, js.KindSemicolon)

		args := p.memberArguments(call, "process", "exit", 1)
		if len(args) == 1 && args[0].Kind == js.KindNumber && p.raw(args[0]) == "1" {
			return p.unwrap(condition.Child(js.FieldArgument))
		}
	}

	return nil
}

func (p script) nodeLoad(value *js.Node, fs string) *js.Node {
	parse := p.memberArguments(p.unwrap(value), "JSON", "parse", 1)
	if len(parse) != 1 {
		return nil
	}

	read := parse[0]

	args := callArguments(read, 2)
	if len(args) != 2 || args[1].Kind != js.KindString {
		return nil
	}

	receiver := p.memberReceiver(read.Child(js.FieldFunction), "readFileSync")

	encoding, ok := scriptString(p.raw(args[1]))
	if receiver == nil || !ok || encoding != "utf8" && encoding != "utf-8" {
		return nil
	}

	if (fs == "" || receiver.Kind != js.KindIdentifier || p.raw(receiver) != fs) &&
		!p.requires(receiver, "node:fs", "fs") {
		return nil
	}

	return args[0]
}

func (p script) nodeInput(n *js.Node, spec consumerSpec) (readContract, bool) {
	if n == nil {
		return readContract{}, false
	}

	switch n.Kind {
	case js.KindString:
		name, ok := scriptString(p.raw(n))
		return readContract{path: name}, ok
	case js.KindNumber:
		return readContract{stdin: true}, p.raw(n) == "0"
	case js.KindSubscriptExpression:
		index := "1"
		if spec.helper != "" {
			index = "2"
		}

		receiver := p.memberReceiver(n.Child(js.FieldObject), "argv")
		ix := n.Child(js.FieldIndex)

		return readContract{path: spec.argument}, spec.argument != "" && ix != nil && ix.Kind == js.KindNumber &&
			p.raw(ix) == index && receiver != nil && receiver.Kind == js.KindIdentifier && p.raw(receiver) == "process" &&
			len(scriptNodes(n, js.KindComment)) == 4
	default:
		return readContract{}, false
	}
}

func (p script) requires(n *js.Node, modules ...string) bool {
	args := callArguments(n, 1)
	if len(args) != 1 || args[0].Kind != js.KindString {
		return false
	}

	fn := n.Child(js.FieldFunction)
	if fn.Kind != js.KindIdentifier || p.raw(fn) != "require" {
		return false
	}

	module, ok := scriptString(p.raw(args[0]))
	for _, name := range modules {
		if ok && module == name {
			return true
		}
	}

	return false
}

func (p script) memberArguments(call *js.Node, object, name string, count int) []*js.Node {
	args := callArguments(call, count)

	receiver := p.memberReceiver(call.Child(js.FieldFunction), name)
	if receiver == nil || receiver.Kind != js.KindIdentifier || p.raw(receiver) != object {
		return nil
	}

	return args
}

func (p script) memberReceiver(n *js.Node, name string) *js.Node {
	if n == nil || n.Kind != js.KindMemberExpression {
		return nil
	}

	object, property := n.Child(js.FieldObject), n.Child(js.FieldProperty)
	if object == nil || property == nil || property.Kind != js.KindPropertyIdentifier || p.raw(property) != name ||
		!memberChildren(n, object, property) {
		return nil
	}

	return object
}

func callArguments(n *js.Node, count int) []*js.Node {
	if n == nil || n.Kind != js.KindCallExpression {
		return nil
	}

	fn, args := n.Child(js.FieldFunction), n.Child(js.FieldArguments)
	if fn == nil || args == nil || !scriptChildren(n, fn, args) {
		return nil
	}

	nodes := scriptNodes(args, js.KindComment)
	if len(nodes) != 2*count+1 || nodes[0].Kind != js.KindOpenParen || nodes[len(nodes)-1].Kind != js.KindCloseParen {
		return nil
	}

	out := make([]*js.Node, 0, count)

	for i, node := range nodes[1 : len(nodes)-1] {
		if i%2 == 0 {
			out = append(out, node)
		} else if node.Kind != js.KindComma {
			return nil
		}
	}

	return out
}

func scriptNodes(n *js.Node, ignored ...string) []*js.Node {
	var out []*js.Node

	for _, child := range n.Children {
		skip := false
		for _, kind := range ignored {
			skip = skip || child.Kind == kind
		}

		if !skip {
			out = append(out, child)
		}
	}

	return out
}
