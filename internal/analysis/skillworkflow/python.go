package skillworkflow

import (
	"math"
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/source"
)

func pythonOutput(in input) (outputShape, bool) {
	text := in.unit.View.Text()
	// The capture is UTF-8. An explicit source encoding can make Python decode
	// physical literals differently, so leave that scenario unverified.
	if strings.Contains(text, "coding:") || strings.Contains(text, "coding=") {
		return outputShape{}, false
	}

	tree, ok := in.unit.Tree.(parse.PythonTree)
	if !ok || tree.Root.Kind() != frontend.Module {
		return outputShape{}, false
	}

	body := tree.Root.List(frontend.Body)
	if len(body) != 2 || body[0].Kind() != frontend.Import || body[1].Kind() != frontend.Expr {
		return outputShape{}, false
	}

	imports := body[0].List(frontend.Names)
	if len(imports) != 1 || imports[0].String(frontend.FieldName) != "json" || imports[0].String(frontend.Asname) != "" {
		return outputShape{}, false
	}

	call := body[1].Child(frontend.FieldValue)
	printer := call.Child(frontend.Func)

	dumps := pythonArgument(call)
	if dumps == nil || printer.Kind() != frontend.Name || printer.String(frontend.ID) != "print" {
		return outputShape{}, false
	}

	member := dumps.Child(frontend.Func)
	pkg := member.Child(frontend.FieldValue)

	object := pythonArgument(dumps)
	if object.Kind() != frontend.Dict || member.Kind() != frontend.Attribute || member.String(frontend.Attr) != "dumps" ||
		pkg.Kind() != frontend.Name || pkg.String(frontend.ID) != "json" {
		return outputShape{}, false
	}

	keys, ok := pythonObject(text, object, 1)

	return outputShape{keys: keys, span: source.Span{Start: object.Start, End: object.End}}, ok
}

func pythonArgument(call *frontend.Node) *frontend.Node {
	if call.Kind() != frontend.Call || len(call.List(frontend.Keywords)) != 0 {
		return nil
	}

	args := call.List(frontend.Args)
	if len(args) == 1 {
		return args[0]
	}

	return nil
}

func pythonObject(sourceText string, n *frontend.Node, depth int) (map[string]struct{}, bool) {
	names, values := n.List(frontend.Keys), n.List(frontend.Values)
	if len(names) != len(values) || len(names) > maxJSONKeys {
		return nil, false
	}

	keys := make(map[string]struct{}, len(names))
	for i, name := range names {
		text, ok := name.Field(frontend.FieldValue).Text()

		_, duplicate := keys[text]
		if name.Kind() != frontend.Constant || !ok || duplicate || !pythonValue(sourceText, values[i], depth+1) {
			return nil, false
		}

		keys[text] = struct{}{}
	}

	return keys, true
}

func pythonValue(sourceText string, n *frontend.Node, depth int) bool {
	if depth > maxJSONDepth {
		return false
	}

	switch n.Kind() {
	case frontend.Dict:
		_, ok := pythonObject(sourceText, n, depth)
		return ok
	case frontend.List, frontend.Tuple:
		for _, child := range n.List(frontend.Elts) {
			if !pythonValue(sourceText, child, depth+1) {
				return false
			}
		}

		return true
	case frontend.Constant:
		return pythonConstant(sourceText, n)
	case frontend.UnaryOp:
		op := n.String(frontend.Op)
		operand := n.Child(frontend.Operand)

		return (op == frontend.OpUAdd || op == frontend.OpUSub) && operand.Kind() == frontend.Constant &&
			pythonNumber(sourceText, operand)
	default:
		return false
	}
}

func pythonConstant(sourceText string, n *frontend.Node) bool {
	switch n.Field(frontend.FieldValue).Kind() {
	case frontend.ValueBool, frontend.ValueString:
		return true
	case frontend.ValueNull:
		return sourceText[n.Start:n.End] == "None" || pythonNumber(sourceText, n)
	default:
		return false
	}
}

func pythonNumber(sourceText string, n *frontend.Node) bool {
	// The Python IR keeps truthiness for numeric literals. Read the bounded
	// physical spelling to distinguish JSON-compatible numbers from complex
	// values, infinities and other constants such as Ellipsis.
	if _, numeric := n.Value(frontend.NumericTruth); !numeric {
		return false
	}

	text := strings.ReplaceAll(sourceText[n.Start:n.End], "_", "")
	if _, err := strconv.ParseUint(text, 0, 64); err == nil {
		return true
	}

	number, err := strconv.ParseFloat(text, 64)

	return err == nil && !math.IsNaN(number) && !math.IsInf(number, 0)
}
