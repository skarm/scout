package skillworkflow

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/skarm/scout/internal/syntax/parse"
	js "github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
)

func shellWrite(tree parse.ShellTree, text string) source.Span {
	if tree.Tree == nil || len(tree.Tree.Statements) == 0 {
		return source.Span{}
	}

	cmd := simpleCommand(tree.Tree.Statements[0])
	if cmd == nil || len(cmd.Redirects) != 1 {
		return source.Span{}
	}

	redirect := cmd.Redirects[0]
	if redirect.Op != shellsyntax.RedirectOutput && redirect.Op != shellsyntax.RedirectAppend {
		return source.Span{}
	}

	target, ok := literal(redirect.Target, text)
	if _, local := localPath(target); !ok || !local {
		return source.Span{}
	}

	return redirect.Span
}

func goWrite(tree parse.GoTree, helper string) source.Span {
	if tree.Tree == nil || tree.Tree.Name.Name != "main" || strings.HasSuffix(helper, "_test.go") {
		return source.Span{}
	}

	for _, decl := range tree.Tree.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "main" || fn.Recv != nil || fn.Body == nil || len(fn.Body.List) == 0 {
			continue
		}

		call := firstGoCall(fn.Body.List[0])
		if call == nil || len(call.Args) == 0 {
			continue
		}

		member, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !(member.Sel.Name == "WriteFile" && len(call.Args) == 3 || member.Sel.Name == "Create" && len(call.Args) == 1) {
			continue
		}

		pkg, ok := member.X.(*ast.Ident)
		if !ok || tree.Bindings.Lookup(pkg) != nil {
			continue
		}

		if name, ok := call.Args[0].(*ast.BasicLit); !ok || name.Kind != token.STRING {
			continue
		}

		for _, imp := range tree.Tree.Imports {
			if imp.Path.Value == `"os"` && (imp.Name == nil && pkg.Name == "os" || imp.Name != nil && imp.Name.Name == pkg.Name) {
				return source.Span{Start: tree.Tokens.PositionFor(call.Pos(), false).Offset, End: tree.Tokens.PositionFor(call.End(), false).Offset}
			}
		}
	}

	return source.Span{}
}

func firstGoCall(stmt ast.Stmt) *ast.CallExpr {
	var expr ast.Expr

	switch s := stmt.(type) {
	case *ast.ExprStmt:
		expr = s.X
	case *ast.AssignStmt:
		if len(s.Rhs) == 1 {
			expr = s.Rhs[0]
		}
	}

	call, _ := expr.(*ast.CallExpr)

	return call
}

func (p script) nodeWrite(root *js.Node) source.Span {
	if root == nil || root.Kind != js.KindProgram {
		return source.Span{}
	}

	body := scriptNodes(root, js.KindComment, js.KindHashBangLine)
	if len(body) < 2 {
		return source.Span{}
	}

	name := p.fsBinding(body[0])
	if name == "" || body[1].Kind != js.KindExpressionStatement {
		return source.Span{}
	}

	call := onlyScriptChild(body[1], js.KindComment, js.KindSemicolon)
	for _, method := range []string{"writeFileSync", "appendFileSync", "writeFile", "appendFile"} {
		receiver := p.memberReceiver(call.Child(js.FieldFunction), method)
		if receiver == nil || receiver.Kind != js.KindIdentifier || p.raw(receiver) != name {
			continue
		}

		arity := 2
		if !strings.HasSuffix(method, "Sync") {
			arity = 3
		}

		for _, n := range []int{arity, arity + 1} {
			if args := callArguments(call, n); len(args) > 0 && args[0].Kind == js.KindString {
				return source.Span{Start: call.Start, End: call.End}
			}
		}
	}

	return source.Span{}
}

func (p script) fsBinding(decl *js.Node) string {
	name, value := p.nodeBinding(decl)
	if name != "" && p.requires(value, "node:fs", "fs") {
		return name
	}

	if decl.Kind != js.KindImportStatement {
		return ""
	}

	src := decl.Child(js.FieldSource)
	if src == nil {
		return ""
	}

	mod, ok := scriptString(p.raw(src))
	if !ok || mod != "node:fs" && mod != "fs" {
		return ""
	}

	for _, child := range decl.Children {
		if child.Kind != js.KindImportClause {
			continue
		}

		binding := onlyScriptChild(child, js.KindComment)
		if binding == nil {
			return ""
		}

		if binding.Kind == js.KindNamespaceImport {
			for _, id := range binding.Children {
				if id.Kind == js.KindIdentifier {
					return p.raw(id)
				}
			}
		}

		if binding.Kind == js.KindIdentifier {
			return p.raw(binding)
		}
	}

	return ""
}
