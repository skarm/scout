package document

import (
	"context"
	"encoding/base64"
	"strings"
	"unicode/utf8"

	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
)

func (f *filePreparation) projectDecodedHook(ctx context.Context, unit Unit, depth int) bool {
	tree, ok := unit.Tree.(parse.ShellTree)
	if !ok || unit.HookCommandText || tree.ExecutionError != nil {
		return false
	}

	script, ok := decodedHook(unit.View, tree)
	if !ok {
		return false
	}

	at, err := script.Original(source.Span{End: len(script.Text())})
	if err != nil || depth >= maxNestedScripts || len(f.units)+len(f.shellUnits)+1 >= MaxRegions {
		f.hookShellGap(unit.Span.Start)
		return false
	}

	unit.HookDecoder = true
	f.publishUnit(ctx, unit)
	f.parseHookUnit(ctx, script, at, depth+1, "")

	return true
}

// decodedHook projects a complete, literal decoder pipeline. The wrapper is
// still analyzed independently. No shell, environment or network is consulted.
func decodedHook(parent source.View, tree parse.ShellTree) (source.View, bool) {
	part, ok := scriptOperand(parent, tree)
	if !ok {
		return source.View{}, false
	}

	token := decoderInput(part.Tree)
	if token == nil {
		return source.View{}, false
	}

	raw, ok := token.Literal()
	if !ok || raw == "" || strings.HasPrefix(raw, "-") {
		return source.View{}, false
	}

	data, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil || !utf8.Valid(data) || strings.ContainsRune(string(data), 0) {
		return source.View{}, false
	}

	text := string(data)
	if part.Kind == shellsyntax.PartSubstitution {
		text = strings.TrimRight(text, "\n")
	}

	if strings.TrimSpace(text) == "" {
		return source.View{}, false
	}

	v, err := parent.Select([]source.Span{token.Span})
	if err != nil {
		return source.View{}, false
	}

	v, err = v.Replace([]source.Replacement{{Span: source.Span{End: len(v.Text())}, Text: text}})

	return v, err == nil
}

func singleStatement(tree *shellsyntax.File) *shellsyntax.Statement {
	if tree == nil || tree.OmittedExecution || len(tree.Statements) != 1 {
		return nil
	}

	s := tree.Statements[0]
	if s.Negated || s.Background || s.Next != "" {
		return nil
	}

	return s
}

func plainWords(c *shellsyntax.Command) []*shellsyntax.Word {
	if len(c.Assignments)+len(c.Redirects) != 0 {
		return nil
	}

	return c.Words
}

func decoderInput(tree *shellsyntax.File) *shellsyntax.Word {
	s := singleStatement(tree)
	if s == nil || len(s.Commands) != 2 || len(s.Pipes) != 1 || s.Pipes[0] != shellsyntax.Pipe {
		return nil
	}

	producer, decoder := plainWords(s.Commands[0]), plainWords(s.Commands[1])
	if len(decoder) != 2 || len(producer) < 2 {
		return nil
	}

	tool, _ := decoder[0].Literal()

	flag, _ := decoder[1].Literal()
	if tool != "base64" || flag != "-d" && flag != "--decode" {
		return nil
	}

	name, _ := producer[0].Literal()

	format, _ := producer[1].Literal()
	if name == "echo" && len(producer) == 2 || name == "printf" && len(producer) == 3 && (format == "%s" || format == "%s\\n") {
		return producer[len(producer)-1]
	}

	return nil
}

func scriptOperand(parent source.View, tree parse.ShellTree) (shellsyntax.Part, bool) {
	if tree.DeclarationError != nil {
		return shellsyntax.Part{}, false
	}

	stmt := singleStatement(tree.Declarations)
	if stmt == nil || len(stmt.Commands) != 1 {
		return shellsyntax.Part{}, false
	}

	words := plainWords(stmt.Commands[0])
	if len(words) < 2 {
		return shellsyntax.Part{}, false
	}

	name, _ := words[0].Literal()

	operand := words[len(words)-1]
	if operand.Writes || len(operand.Parts) != 1 {
		return shellsyntax.Part{}, false
	}

	part := operand.Parts[0]
	if name == "." || name == "source" {
		start := operand.Span.Start
		if len(words) != 2 || part.Kind != shellsyntax.PartProcessSubstitution ||
			start < 0 || start >= len(parent.Text()) || !strings.HasPrefix(parent.Text()[start:], "<(") {
			return shellsyntax.Part{}, false
		}
	} else {
		flag, _ := words[1].Literal()
		eval := name == "eval" && len(words) == 2

		script := hookShellInterpreter(name) && len(words) == 3 && flag == "-c"
		if !(eval || script) || !part.Quoted || part.Kind != shellsyntax.PartSubstitution {
			return shellsyntax.Part{}, false
		}
	}

	return part, true
}
