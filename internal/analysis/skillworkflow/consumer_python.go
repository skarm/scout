package skillworkflow

import (
	"strings"

	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/source"
)

func pythonRead(code string, root *frontend.Node, argument string) (readContract, bool) {
	if root.Kind() != frontend.Module || pythonCodingCookie(code) {
		return readContract{}, false
	}

	body := root.List(frontend.Body)
	if len(body) < 2 || !pythonConsumerLayout(code, body) {
		return readContract{}, false
	}

	imports := map[string]bool{}

	for len(body) > 1 && body[0].Kind() == frontend.Import {
		for _, name := range body[0].List(frontend.Names) {
			pkg := name.String(frontend.FieldName)
			if pkg != "json" && pkg != "sys" || name.String(frontend.Asname) != "" || imports[pkg] {
				return readContract{}, false
			}

			imports[pkg] = true
		}

		body = body[1:]
	}

	if !imports["json"] || len(body) > 2 {
		return readContract{}, false
	}

	check := body[len(body)-1]

	object, keyNode := pythonKeyCheck(code, check)
	if keyNode.Kind() != frontend.Constant {
		return readContract{}, false
	}

	key, ok := keyNode.Field(frontend.FieldValue).Text()
	if !ok {
		return readContract{}, false
	}

	if len(body) == 2 {
		targets := body[0].List(frontend.Targets)
		if body[0].Kind() != frontend.Assign || len(targets) != 1 || object.Kind() != frontend.Name ||
			targets[0].Kind() != frontend.Name || targets[0].String(frontend.ID) != object.String(frontend.ID) {
			return readContract{}, false
		}

		object = body[0].Child(frontend.FieldValue)
	}

	if !pythonMember(object.Child(frontend.Func), "json", "load") {
		return readContract{}, false
	}

	reader, ok := pythonReadFile(code, pythonArgument(object), imports["sys"], argument)
	reader.key = key
	reader.span = source.Span{Start: check.Start, End: check.End}

	return reader, ok
}

func pythonConsumerLayout(code string, body []*frontend.Node) bool {
	for i, stmt := range body {
		lineStart := strings.LastIndexAny(code[:stmt.Start], "\r\n") + 1
		switch {
		case i == 0:
			if lineStart != stmt.Start && !(lineStart == 0 && code[:stmt.Start] == "\ufeff") {
				return false
			}
		case lineStart < body[i-1].End:
			if strings.TrimSpace(code[body[i-1].End:stmt.Start]) != ";" {
				return false
			}
		default:
			if lineStart != stmt.Start {
				return false
			}
		}
	}

	return true
}

func pythonKeyCheck(code string, check *frontend.Node) (object, key *frontend.Node) {
	value := check.Child(frontend.FieldValue)
	switch {
	case check.Kind() == frontend.Assert && len(check.List(frontend.Targets)) == 1 && value.Kind() == frontend.Compare && value.String(frontend.Op) == "in":
		return value.Child(frontend.Right), value.Child(frontend.Left)
	case check.Kind() == frontend.Assert && len(check.List(frontend.Targets)) == 1 &&
		value.Kind() == frontend.UnsupportedExpression:
		parts := value.List(frontend.Body)
		if len(parts) == 2 && value.Start == parts[0].Start && value.End == parts[1].End &&
			parts[0].End <= parts[1].Start && strings.TrimSpace(code[parts[0].End:parts[1].Start]) == "in" {
			return parts[1], parts[0]
		}
	case check.Kind() == frontend.Expr && value.Kind() == frontend.Subscript:
		return value.Child(frontend.FieldValue), value.Child(frontend.Slice)
	}

	return nil, nil
}

func pythonReadFile(code string, call *frontend.Node, hasSys bool, argument string) (readContract, bool) {
	if hasSys && pythonMember(call, "sys", "stdin") {
		return readContract{stdin: true}, true
	}

	fun := call.Child(frontend.Func)

	args, kws := call.List(frontend.Args), call.List(frontend.Keywords)
	if call.Kind() != frontend.Call || fun.Kind() != frontend.Name || fun.String(frontend.ID) != "open" ||
		len(args) != 1 || len(kws) > 1 {
		return readContract{}, false
	}

	if len(kws) == 1 {
		encoding, ok := kws[0].Child(frontend.FieldValue).Field(frontend.FieldValue).Text()
		if kws[0].String(frontend.FieldArg) != "encoding" || !ok || !strings.EqualFold(encoding, "utf-8") {
			return readContract{}, false
		}
	}

	input := args[0]
	if input.Kind() == frontend.Constant {
		name, ok := input.Field(frontend.FieldValue).Text()
		return readContract{path: name}, ok
	}

	index := input.Child(frontend.Slice)

	return readContract{path: argument}, hasSys && argument != "" && input.Kind() == frontend.Subscript &&
		index.Kind() == frontend.Constant && code[index.Start:index.End] == "1" &&
		pythonMember(input.Child(frontend.FieldValue), "sys", "argv")
}

func pythonMember(n *frontend.Node, object, name string) bool {
	receiver := n.Child(frontend.FieldValue)

	return n.Kind() == frontend.Attribute && n.String(frontend.Attr) == name && receiver.Kind() == frontend.Name &&
		receiver.String(frontend.ID) == object
}
