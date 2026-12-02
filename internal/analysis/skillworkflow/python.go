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
	if pythonCodingCookie(text) {
		return outputShape{}, false
	}

	tree, ok := in.unit.Tree.(parse.PythonTree)
	if !ok || tree.Root.Kind() != frontend.Module {
		return outputShape{}, false
	}

	body := tree.Root.List(frontend.Body)
	if len(body) != 2 || body[0].Kind() != frontend.Import || body[1].Kind() != frontend.Expr ||
		!pythonModuleStatements(text, body[0], body[1]) {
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

func pythonCodingCookie(text string) bool {
	text = strings.TrimPrefix(text, "\ufeff")

	for range 2 {
		end := strings.IndexAny(text, "\r\n")
		if end < 0 {
			end = len(text)
		}

		line := strings.TrimLeft(text[:end], " \t\f")
		if strings.HasPrefix(line, "#") && (strings.Contains(line, "coding:") || strings.Contains(line, "coding=")) {
			return true
		}

		if end == len(text) {
			break
		}

		if strings.HasPrefix(text[end:], "\r\n") {
			end++
		}

		text = text[end+1:]
	}

	return false
}

// Tree-sitter can recover top-level indentation as ordinary statements. Check
// the physical prefixes before treating the projected module as executable.
func pythonModuleStatements(text string, first, second *frontend.Node) bool {
	firstLine := text[strings.LastIndexAny(text[:first.Start], "\r\n")+1 : first.Start]
	if firstLine != "" && !(first.Start == len("\ufeff") && firstLine == "\ufeff") {
		return false
	}

	lineStart := strings.LastIndexAny(text[:second.Start], "\r\n") + 1
	if lineStart < first.End {
		return strings.Trim(text[first.End:second.Start], " \t") == ";"
	}

	return lineStart == second.Start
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
	if _, numeric := n.Value(frontend.NumericTruth); !numeric || n.Start >= n.End {
		return false
	}

	text := sourceText[n.Start:n.End]
	if len(text) >= 2 && text[0] == '0' && strings.ContainsRune("bBoOxX", rune(text[1])) {
		_, err := strconv.ParseUint(text, 0, 64)

		return err == nil
	}

	if !strings.ContainsAny(text, ".eE") && text[0] == '0' && strings.Trim(text, "0_") != "" {
		return false // Python has no implicit octal notation.
	}

	// Go accepts hexadecimal floats and special values. Only decimal number
	// characters belong here, and ParseFloat validates separator placement.
	for _, ch := range text {
		if !strings.ContainsRune("0123456789_.eE+-", ch) {
			return false
		}
	}

	number, err := strconv.ParseFloat(text, 64)

	return err == nil && !math.IsNaN(number) && !math.IsInf(number, 0)
}
