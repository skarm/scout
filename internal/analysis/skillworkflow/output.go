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
		return sqlOutput(ctx, in.file.Content())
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

// SQLite treats backslashes as literal bytes in single-quoted SQL strings.
// The general SQL parser accepts other dialects, so this exact SQLite form
// has its own decoder and does not rely on that parser's escape semantics.
func sqlOutput(ctx context.Context, text string) (outputShape, bool) {
	const (
		keyword = "SELECT"
		white   = " \t\r\n"
	)

	code := strings.TrimLeft(text, white)
	if len(code) < len(keyword) || !strings.EqualFold(code[:len(keyword)], keyword) {
		return outputShape{}, false
	}

	quoted := strings.TrimLeft(code[len(keyword):], white)

	value, end, ok := singleQuoted(quoted)
	if !ok || strings.Trim(quoted[end:], white) != ";" || hasBareCR(value) {
		return outputShape{}, false
	}

	start := len(text) - len(quoted)

	return jsonOutput(ctx, value, source.Span{Start: start, End: start + end})
}

// Recent SQLite CLIs can transform a lone CR even in batch list output.
func hasBareCR(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] == '\r' && (i+1 == len(text) || text[i+1] != '\n') {
			return true
		}
	}

	return false
}

func powershellOutput(ctx context.Context, text string) (outputShape, bool) {
	const (
		command = "Write-Output"
		white   = " \t\r\n"
	)

	code := strings.TrimLeft(strings.TrimPrefix(text, "\ufeff"), white)

	args, ok := strings.CutPrefix(code, command)
	if !ok || len(args) == 0 || !strings.ContainsRune(" \t", rune(args[0])) {
		return outputShape{}, false
	}

	quoted := strings.TrimLeft(args, " \t")

	value, end, ok := singleQuoted(quoted)
	if !ok || strings.Trim(quoted[end:], white) != "" {
		return outputShape{}, false
	}

	// Exclude control characters and typographic quote delimiters from the
	// narrow PowerShell form. JSON escapes can encode these as data.
	for i := range len(value) {
		if value[i] < ' ' || value[i] >= 0x7f {
			return outputShape{}, false
		}
	}

	start := len(text) - len(quoted)

	return jsonOutput(ctx, value, source.Span{Start: start, End: start + end})
}

// singleQuoted decodes the single-quote doubling shared by SQLite and
// PowerShell while retaining the length of the physical literal.
func singleQuoted(text string) (string, int, bool) {
	if len(text) == 0 || text[0] != '\'' {
		return "", 0, false
	}

	for i := 1; i < len(text); i++ {
		if text[i] != '\'' {
			continue
		}

		if i+1 < len(text) && text[i+1] == '\'' {
			i++
			continue
		}

		return strings.ReplaceAll(text[1:i], "''", "'"), i + 1, true
	}

	return "", 0, false
}
