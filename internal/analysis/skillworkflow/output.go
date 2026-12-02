package skillworkflow

import (
	"context"
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/internal/syntax/sqlsyntax"
)

func output(ctx context.Context, in input, model launch, command *shellsyntax.Command) (outputShape, bool) {
	switch model.language {
	case language.Shell:
		return shellOutput(ctx, in, model.helper, command)
	case language.Python:
		return pythonOutput(in)
	case language.JavaScript, language.TypeScript:
		return scriptOutput(in, model.language == language.TypeScript)
	case language.Go:
		return goOutput(ctx, in)
	case language.SQL:
		return sqlOutput(ctx, in)
	case "powershell":
		return powershellOutput(ctx, in.file.Content())
	default:
		return outputShape{}, false
	}
}

func jsonOutput(ctx context.Context, text string, span source.Span) (outputShape, bool) {
	if len(text) > maxHelperBytes {
		return outputShape{}, false
	}

	root, err := jsonconfig.Parse(ctx, text)
	if err != nil || root.Kind != jsonconfig.KindObject || len(root.Members) > maxJSONKeys || !jsonDepth(root, 1) {
		return outputShape{}, false
	}

	keys := make(map[string]struct{}, len(root.Members))
	for _, member := range root.Members {
		keys[member.Key] = struct{}{}
	}

	return outputShape{keys: keys, span: span}, true
}

func jsonDepth(node *jsonconfig.Node, depth int) bool {
	if depth > maxJSONDepth {
		return false
	}

	for _, member := range node.Members {
		if !jsonDepth(member.Value, depth+1) {
			return false
		}
	}

	for _, child := range node.Elements {
		if !jsonDepth(child, depth+1) {
			return false
		}
	}

	return true
}

func shellOutput(ctx context.Context, in input, helper string, command *shellsyntax.Command) (outputShape, bool) {
	if helper != "" {
		tree, ok := in.unit.Tree.(parse.ShellTree)
		if !ok || tree.ExecutionError != nil || tree.Tree == nil || tree.Tree.OmittedExecution ||
			len(tree.Tree.Statements) != 1 || strings.Contains(in.unit.View.Text(), "\r") {
			return outputShape{}, false
		}

		statement := tree.Tree.Statements[0]

		command = simpleCommand(statement)
		if command == nil || len(command.Redirects) != 0 || (statement.Next != "" && statement.Next != "newline") {
			return outputShape{}, false
		}
	}

	markdownText := ""
	if helper == "" {
		markdownText = in.unit.View.Text()
	}

	args, ok := arguments(command, markdownText)
	if !ok || len(args) != 3 || args[0] != "printf" || args[1] != `%s\n` {
		return outputShape{}, false
	}

	return jsonOutput(ctx, args[2], command.Words[2].Span)
}

func goOutput(ctx context.Context, in input) (outputShape, bool) {
	tree, ok := in.unit.Tree.(parse.GoTree)
	if !ok || tree.Tree == nil || tree.Tree.Name.Name != "main" || len(tree.Tree.Decls) != 2 ||
		len(tree.Tree.Imports) != 1 || strings.HasSuffix(in.file.Metadata().Path, "_test.go") ||
		strings.Contains(in.unit.View.Text(), "//go:") || strings.Contains(in.unit.View.Text(), "// +build") {
		return outputShape{}, false
	}

	imported := tree.Tree.Imports[0]
	if imported.Name != nil || imported.Path.Value != `"fmt"` {
		return outputShape{}, false
	}

	main, ok := tree.Tree.Decls[1].(*ast.FuncDecl)
	if !ok || main.Name.Name != "main" || main.Recv != nil || main.Type.TypeParams != nil ||
		len(main.Type.Params.List) != 0 || main.Type.Results != nil || main.Body == nil || len(main.Body.List) != 1 {
		return outputShape{}, false
	}

	expression, ok := main.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return outputShape{}, false
	}

	call, ok := expression.X.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || call.Ellipsis.IsValid() {
		return outputShape{}, false
	}

	member, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || member.Sel.Name != "Println" {
		return outputShape{}, false
	}

	pkg, ok := member.X.(*ast.Ident)
	if !ok || pkg.Name != "fmt" {
		return outputShape{}, false
	}

	literal, ok := call.Args[0].(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return outputShape{}, false
	}

	value, err := strconv.Unquote(literal.Value)
	if err != nil {
		return outputShape{}, false
	}

	span := source.Span{Start: tree.Tokens.PositionFor(literal.Pos(), false).Offset, End: tree.Tokens.PositionFor(literal.End(), false).Offset}

	return jsonOutput(ctx, value, span)
}

func sqlOutput(ctx context.Context, in input) (outputShape, bool) {
	tree, ok := in.unit.Tree.(sqlsyntax.Tree)
	if !ok || tree.Limited || len(tree.Statements) != 1 {
		return outputShape{}, false
	}

	tokens := tree.Statements[0].Tokens
	if len(tokens) != 2 || tokens[0].Kind != sqlsyntax.KindWord || tokens[0].Text != "SELECT" || tokens[1].Kind != sqlsyntax.KindString {
		return outputShape{}, false
	}

	text := in.unit.View.Text()

	span := source.Span{Start: tokens[1].Start, End: tokens[1].End}
	if strings.Trim(text[:tokens[0].Start], " \t\r\n") != "" ||
		strings.Trim(text[tokens[0].End:span.Start], " \t\r\n") != "" ||
		strings.Trim(text[span.End:], " \t\r\n") != ";" {
		return outputShape{}, false
	}

	return jsonOutput(ctx, tokens[1].Text, span)
}

func powershellOutput(ctx context.Context, text string) (outputShape, bool) {
	const prefix = "Write-Output '"

	code := strings.Trim(text, " \t\r\n")
	if !strings.HasPrefix(code, prefix) || len(code) <= len(prefix) || code[len(code)-1] != '\'' {
		return outputShape{}, false
	}

	value := code[len(prefix) : len(code)-1]
	// Quotes, line separators and non-ASCII PowerShell quote variants are
	// excluded. JSON Unicode escapes are available inside a literal.
	for i := range len(value) {
		if value[i] < ' ' || value[i] >= 0x7f || value[i] == '\'' {
			return outputShape{}, false
		}
	}

	start := len(text) - len(strings.TrimLeft(text, " \t\r\n")) + len(prefix) - 1

	return jsonOutput(ctx, value, source.Span{Start: start, End: start + len(value) + 2})
}
