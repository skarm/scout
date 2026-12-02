package skillworkflow

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/internal/syntax/source"
)

type script struct {
	text       string
	typescript bool
}

func scriptOutput(in input, typescript bool) (outputShape, bool) {
	tree, ok := in.unit.Tree.(scriptsyntax.Tree)
	if !ok || tree.Root == nil || tree.Root.Kind != scriptsyntax.KindProgram {
		return outputShape{}, false
	}

	p := script{text: in.unit.View.Text(), typescript: typescript}

	body := onlyScriptChild(tree.Root, scriptsyntax.KindComment)
	if body == nil || body.Kind != scriptsyntax.KindExpressionStatement {
		return outputShape{}, false
	}

	log := onlyScriptChild(body, scriptsyntax.KindComment, scriptsyntax.KindSemicolon)
	encode := p.callArgument(log, "console", "log")
	object := p.callArgument(encode, "JSON", "stringify")

	object = p.unwrap(object)
	if object == nil || object.Kind != scriptsyntax.KindObject {
		return outputShape{}, false
	}

	keys, ok := p.objectKeys(object, 1)

	return outputShape{keys: keys, span: source.Span{Start: object.Start, End: object.End}}, ok
}

func (p script) callArgument(call *scriptsyntax.Node, receiver, name string) *scriptsyntax.Node {
	if call == nil || call.Kind != scriptsyntax.KindCallExpression {
		return nil
	}

	fn, args := call.Child(scriptsyntax.FieldFunction), call.Child(scriptsyntax.FieldArguments)
	if fn == nil || fn.Kind != scriptsyntax.KindMemberExpression || args == nil || args.Kind != "arguments" ||
		!scriptChildren(call, fn, args) {
		return nil
	}

	obj, property := fn.Child(scriptsyntax.FieldObject), fn.Child(scriptsyntax.FieldProperty)
	if obj == nil || obj.Kind != scriptsyntax.KindIdentifier || property == nil || property.Kind != scriptsyntax.KindPropertyIdentifier ||
		p.raw(obj) != receiver || p.raw(property) != name || !memberChildren(fn, obj, property) {
		return nil
	}

	return onlyScriptChild(args, scriptsyntax.KindOpenParen, scriptsyntax.KindCloseParen, scriptsyntax.KindComment)
}

func scriptChildren(parent *scriptsyntax.Node, first, last *scriptsyntax.Node) bool {
	i := 0

	for _, child := range parent.Children {
		if child.Kind == scriptsyntax.KindComment {
			continue
		}

		if i == 0 && child != first || i == 1 && child != last || i > 1 {
			return false
		}

		i++
	}

	return i == 2
}

func memberChildren(parent, object, property *scriptsyntax.Node) bool {
	nodes := parent.Children

	return len(nodes) == 3 && nodes[0] == object && nodes[1].Kind == scriptsyntax.KindDot && nodes[2] == property
}

func onlyScriptChild(n *scriptsyntax.Node, ignored ...string) *scriptsyntax.Node {
	var found *scriptsyntax.Node

	for _, child := range n.Children {
		skip := false

		for _, kind := range ignored {
			if child.Kind == kind {
				skip = true
				break
			}
		}

		if !skip {
			if found != nil {
				return nil
			}

			found = child
		}
	}

	return found
}

func (p script) raw(n *scriptsyntax.Node) string {
	return p.text[n.Start:n.End]
}

func (p script) unwrap(n *scriptsyntax.Node) *scriptsyntax.Node {
	for i := 0; n != nil && i < maxJSONDepth; i++ {
		switch {
		case n.Kind == scriptsyntax.KindParenthesizedExpression:
			n = onlyScriptChild(n, scriptsyntax.KindOpenParen, scriptsyntax.KindCloseParen, scriptsyntax.KindComment)
		case p.typescript && n.Kind == scriptsyntax.KindAsExpression && len(n.Children) == 3 &&
			n.Children[1].Kind == scriptsyntax.KindAs && p.raw(n.Children[2]) == "const" &&
			!strings.ContainsAny(p.text[n.Children[0].End:n.Children[1].Start], "\r\n\u2028\u2029"):
			n = n.Children[0]
		default:
			return n
		}
	}

	return nil
}

func (p script) objectKeys(object *scriptsyntax.Node, depth int) (map[string]struct{}, bool) {
	keys := make(map[string]struct{})

	for _, child := range object.Children {
		switch child.Kind {
		case scriptsyntax.KindOpenBrace, scriptsyntax.KindCloseBrace, scriptsyntax.KindComma, scriptsyntax.KindComment:
			continue
		case scriptsyntax.KindPair:
			key, value := child.Child(scriptsyntax.FieldKey), child.Child(scriptsyntax.FieldValue)
			name, ok := p.key(key)

			_, duplicate := keys[name]
			if !ok || duplicate || name == "__proto__" || len(keys) >= maxJSONKeys || !p.value(value, depth+1) {
				return nil, false
			}

			keys[name] = struct{}{}
		default:
			return nil, false
		}
	}

	return keys, true
}

func (p script) key(n *scriptsyntax.Node) (string, bool) {
	if n == nil {
		return "", false
	}

	switch n.Kind {
	case scriptsyntax.KindString:
		return scriptString(p.raw(n))
	case scriptsyntax.KindPropertyIdentifier:
		text := p.raw(n)
		return text, !strings.ContainsRune(text, '\\')
	default:
		return "", false
	}
}

func (p script) value(n *scriptsyntax.Node, depth int) bool {
	if depth > maxJSONDepth {
		return false
	}

	n = p.unwrap(n)
	if n == nil {
		return false
	}

	switch n.Kind {
	case scriptsyntax.KindObject:
		_, ok := p.objectKeys(n, depth)
		return ok
	case scriptsyntax.KindArray:
		return p.array(n, depth)
	case scriptsyntax.KindString:
		_, ok := scriptString(p.raw(n))
		return ok
	case scriptsyntax.KindNull, scriptsyntax.KindTrue, scriptsyntax.KindFalse:
		return true
	case scriptsyntax.KindNumber, scriptsyntax.KindUnaryExpression:
		raw := p.raw(n)
		number, err := strconv.ParseFloat(raw, 64)

		return err == nil && !math.IsNaN(number) && !math.IsInf(number, 0) && json.Valid([]byte(raw))
	default:
		return false
	}
}

func (p script) array(n *scriptsyntax.Node, depth int) bool {
	expectValue := true

	for _, child := range n.Children {
		switch child.Kind {
		case scriptsyntax.KindOpenBracket, scriptsyntax.KindCloseBracket, scriptsyntax.KindComment:
			continue
		case scriptsyntax.KindComma:
			if expectValue {
				return false
			}

			expectValue = true
		default:
			if !expectValue || !p.value(child, depth+1) {
				return false
			}

			expectValue = false
		}
	}

	return true
}

func scriptString(raw string) (string, bool) {
	if len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		text := raw[1 : len(raw)-1]

		return text, !strings.ContainsAny(text, "\\\r\n")
	}

	if !jsonconfig.ValidStringUnicode(raw) {
		return "", false
	}

	var text string

	err := json.Unmarshal([]byte(raw), &text)

	return text, err == nil
}
