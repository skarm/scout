package shellsyntax_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/syntax/shellsyntax"
)

func TestDeclarationProjectionBodyAndQuotes(t *testing.T) {
	for _, tc := range []struct {
		delimiter, body string
		quoted          bool
	}{
		{delimiter: "EOF", body: "registry=$SRC\n", quoted: false},
		{delimiter: "'EOF'", body: "registry=$SRC\n", quoted: true},
		{delimiter: "EOF", body: "registry=https://пример.invalid\n", quoted: false},
		{delimiter: "END$OF", body: "registry=$SRC\n", quoted: false},
		{delimiter: "END'$'OF", body: "registry=$SRC\n", quoted: true},
	} {
		text := "cat > .npmrc <<" + tc.delimiter + "\n" + tc.body + strings.ReplaceAll(tc.delimiter, "'", "") + "\n"
		tree, e := shellsyntax.ParseDeclarations(context.Background(), text)
		if e != nil {
			t.Fatal(e)
		}
		redirs := tree.Statements[0].Commands[0].Redirects
		r := redirs[len(redirs)-1]
		if r.Body == nil || text[r.Body.Span.Start:r.Body.Span.End] != tc.body || r.QuotedDelimiter != tc.quoted {
			t.Fatalf("physical heredoc boundary: %+v", r)
		}
	}
	text := "SRC='Привет🙂'; if :; then npm config set registry \"$SRC\"; fi"
	tree, e := shellsyntax.ParseDeclarations(context.Background(), text)
	if e != nil {
		t.Fatal(e)
	}
	v, ok := tree.Statements[0].Commands[0].Assignments[0].Value.Literal()
	if !ok || v != "Привет🙂" {
		t.Fatalf("literal corrupted: %q", v)
	}
}

func TestDeclarationProjectionBudgets(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := shellsyntax.ParseDeclarations(ctx, "npm install"); !errors.Is(e, context.Canceled) {
		t.Fatal("cancel ignored")
	}
	for _, text := range []string{strings.Repeat("x", shellsyntax.MaxBytes+1), strings.Repeat("if :; then ", shellsyntax.MaxDepth+2) + ":" + strings.Repeat("; fi", shellsyntax.MaxDepth+2)} {
		_, e := shellsyntax.ParseDeclarations(context.Background(), text)
		if _, ok := errors.AsType[*shellsyntax.Error](e); !ok {
			t.Fatalf("limit not reported: %v", e)
		}
	}
}

func TestDeclarationProjectionWhileAndUnknownEffectBarrier(t *testing.T) {
	tree, err := shellsyntax.ParseDeclarations(context.Background(), "while :; do npm config set registry https://example.invalid; done")
	if err != nil {
		t.Fatal(err)
	}
	command := tree.Statements[0].Commands[0]
	if command.Prelude == nil || len(command.Prelude.Statements) != 1 || len(command.Alternatives) != 2 || len(command.Alternatives[0].Statements) != 1 || len(command.Alternatives[1].Statements) != 0 {
		t.Fatal("while projection lost condition, body or zero-iteration alternative")
	}
	tree, err = shellsyntax.ParseDeclarations(context.Background(), "((count++))")
	if err != nil {
		t.Fatal(err)
	}
	command = tree.Statements[0].Commands[0]
	if len(command.Invalidates) != 1 || command.Invalidates[0] != "*" {
		t.Fatal("unknown execution effect did not form a variable barrier")
	}
}

func TestDeclarationNumericParameters(t *testing.T) {
	for _, text := range []string{"(( $# > 0 ))", "(( ${#} == 2 ))", "(( $? != 0 ))", "(( ${?} == 0 ))", "(( ${#title} + 1 > 4 ))"} {
		f, err := shellsyntax.ParseDeclarations(t.Context(), text)
		if err != nil {
			t.Fatal(text, err)
		}
		cmd := f.Statements[0].Commands[0]
		if f.OmittedExecution || !cmd.ReadOnlyTest || len(cmd.NumericTest) != 0 {
			t.Errorf("%s: numeric value not recognized", text)
		}
	}
	for _, text := range []string{"(( ${#items[@]} > 0 ))", "(( ${#items[*]} > 0 ))", "(( ${#items[i++]} > 0 ))", "(( ${title} > 0 ))", "(( ${1} > 0 ))", "(( ${?+word} > 0 ))", "(( ${#title} + i++ ))"} {
		f, err := shellsyntax.ParseDeclarations(t.Context(), text)
		if err != nil {
			t.Fatal(text, err)
		}
		cmd := f.Statements[0].Commands[0]
		if !f.OmittedExecution && len(cmd.NumericTest) == 0 {
			t.Errorf("%s: lost operand or side effect", text)
		}
	}
}

func TestDeclarationSignedSlice(t *testing.T) {
	for _, tc := range []struct {
		expr     string
		readOnly bool
	}{
		{"${name: -2}", true}, {"${name: +1:-1}", true}, {"${name:2:3}", true}, {"${name: -i}", false}, {"${name: -i++}", false}, {"${name:1: -n}", false},
	} {
		f, err := shellsyntax.ParseDeclarations(t.Context(), `printf '%s' "`+tc.expr+`"`)
		if err != nil {
			t.Fatal(tc.expr, err)
		}
		word := f.Statements[0].Commands[0].Words[2]
		if word.Writes == tc.readOnly || f.OmittedExecution == tc.readOnly || !word.Expands {
			t.Errorf("%s: writes=%v omitted=%v expands=%v", tc.expr, word.Writes, f.OmittedExecution, word.Expands)
		}
	}
}

func TestDeclarationFilePredicates(t *testing.T) {
	for _, op := range []string{"-b", "-c", "-p", "-S", "-k", "-g", "-u", "-G", "-O", "-N"} {
		for _, arg := range []string{`"$path"`, `"${path:=default}"`} {
			text := "[[ " + op + " " + arg + " ]]"
			f, err := shellsyntax.ParseDeclarations(t.Context(), text)
			if err != nil {
				t.Fatal(text, err)
			}
			want := arg == `"$path"`
			if f.Statements[0].Commands[0].ReadOnlyTest != want || f.OmittedExecution == want {
				t.Errorf("%s: wrong operand effects", text)
			}
		}
	}
}

func TestDeclarationArrayAndStringOperands(t *testing.T) {
	for _, tc := range []struct {
		expr     string
		readOnly bool
	}{
		{`${!colors[@]}`, true},
		{`${!colors[*]}`, true},
		{`${colors[0]:-gray}`, true},
		{`${colors[1]:-}`, true},
		{`${colors[@]+present}`, true},
		{`${title/blue/green}`, true},
		{`${title/b*/green}`, false},
		{`${title/blue/&}`, false},
		{`${title/blue/~}`, false},
		{`${title//[[:cntrl:]]/}`, true},
		{`${colors[i++]:-gray}`, false},
		{`${colors[0]:=gray}`, false},
		{`${colors[@]+${name:=gray}}`, false},
		{`${title/blue/${name:=green}}`, false},
		{`${title/$(printf blue)/green}`, false},
	} {
		f, err := shellsyntax.ParseDeclarations(t.Context(), `printf '%s' "`+tc.expr+`"`)
		if err != nil {
			t.Fatal(tc.expr, err)
		}
		w := f.Statements[0].Commands[0].Words[2]
		if _, known := w.Literal(); known || w.Writes == tc.readOnly || f.OmittedExecution == tc.readOnly {
			t.Errorf("%s: literal=%v writes=%v omitted=%v", tc.expr, known, w.Writes, f.OmittedExecution)
		}
	}
}

func TestDeclarationVariableFieldCount(t *testing.T) {
	for _, tc := range []struct {
		expr     string
		readOnly bool
	}{
		{`${colors[@]+"${colors[@]}"}`, true},
		{`"${colors[@]+"${colors[@]}"}"`, true},
		{`${colors[@]+"${colors[i++]}"}`, false},
		{`${colors[@]+"${other:=blue}"}`, false},
		{`${title//[[:space:]]/}`, true},
		{`${title/blue/green}`, true},
		{`${title//[[:space:]]/${name:=x}}`, false},
	} {
		f, err := shellsyntax.ParseDeclarations(t.Context(), "printf '%s' "+tc.expr)
		if err != nil {
			t.Fatal(tc.expr, err)
		}
		w := f.Statements[0].Commands[0].Words[2]
		if !w.Expands || w.Writes == tc.readOnly || f.OmittedExecution == tc.readOnly || len(w.Parts) != 1 || w.Parts[0].SingleField {
			t.Errorf("%s: variable fields lost or effects misclassified: %+v", tc.expr, w)
		}
	}
}

func TestDeclarationDefaultAssignment(t *testing.T) {
	const text = `: "${title:=blue}"`
	tree, err := shellsyntax.ParseDeclarations(t.Context(), text)
	if err != nil {
		t.Fatal(err)
	}
	arg := tree.Statements[0].Commands[0].Words[1]
	if tree.OmittedExecution || !arg.Writes || len(arg.Parts) != 1 {
		t.Fatalf("default assignment lost its conditional write: %+v", arg)
	}
	part := arg.Parts[0]
	value, literal := part.Operand.Literal()
	if part.Kind != shellsyntax.PartParameterAssignDefault || part.Text != "title" || !literal || value != "blue" ||
		text[part.Span.Start:part.Span.End] != `${title:=blue}` {
		t.Fatalf("unexpected default assignment: %+v", part)
	}
	for _, body := range []string{
		`: "${title:=${other:=blue}}"`, `: "${title:=$(printf blue)}"`,
		`: "${title:=blue}" other`, `: "${items[0]:=blue}"`, `printf "${title:=blue}"`,
	} {
		f, err := shellsyntax.ParseDeclarations(t.Context(), body)
		if err != nil || !f.OmittedExecution || !f.Statements[0].Commands[0].Words[1].Writes {
			t.Errorf("%s: lost unsupported assignment: %v", body, err)
		}
	}
}

func TestDeclarationTildePrefixReplacement(t *testing.T) {
	const text = `p=${p/#\~/$HOME}; printf '%s' "${p/#\~/$HOME}" ${p/#\~/$HOME}`
	f, err := shellsyntax.ParseDeclarations(t.Context(), text)
	if err != nil {
		t.Fatal(err)
	}
	assignment := f.Statements[0].Commands[0].Assignments[0].Value
	args := f.Statements[1].Commands[0].Words[2:]
	if f.OmittedExecution || assignment.Writes || len(args) != 2 {
		t.Fatalf("unexpected replacement projection: %+v", assignment)
	}
	for i, word := range []*shellsyntax.Word{assignment, args[0], args[1]} {
		if len(word.Parts) != 1 || word.Parts[0].Kind != shellsyntax.PartParameterValue || word.Parts[0].SingleField != (i == 1) {
			t.Errorf("replacement %d lost field splitting semantics: %+v", i, word)
		}
	}
}

func TestDeclarationArrayLengthDivisors(t *testing.T) {
	f, err := shellsyntax.ParseDeclarations(t.Context(), `(( ${#a[@]} / (${#b[@]}) + 4 % ${#c[@]} > ${#d[@]} ))`)
	if err != nil {
		t.Fatal(err)
	}
	operands := f.Statements[0].Commands[0].NumericTest
	if f.OmittedExecution || len(operands) != 4 {
		t.Fatalf("expected four counts, found %d", len(operands))
	}
	for i, word := range operands {
		if len(word.Parts) != 1 || word.Parts[0].Kind != shellsyntax.PartParameterLength ||
			word.Parts[0].InDivisor != (i == 1 || i == 2) {
			t.Errorf("incorrect divisor context for operand %d: %+v", i, word)
		}
	}
}

func TestDeclarationHeredocMaskCollision(t *testing.T) {
	for _, tc := range []struct {
		operator, line string
		collision      bool
	}{
		{"<<", "END_OF", true},
		{"<<-", "\tEND_OF", true},
		{"<<", "END_OF_suffix", false},
		{"<<", "\tEND_OF", false},
	} {
		text := "cat " + tc.operator + "END$OF\n" + tc.line + "\ninside\nEND$OF\nafter\n"
		tree, err := shellsyntax.ParseDeclarations(t.Context(), text)
		if tc.collision {
			if failure, ok := errors.AsType[*shellsyntax.Error](err); !ok || failure.Code != "unsupported_declaration_syntax" || tree != nil {
				t.Errorf("%q: ambiguous delimiter exposed body statements: %v, %v", text, tree, err)
			}
			continue
		}

		if err != nil || len(tree.Statements) != 2 {
			t.Fatalf("%q: expected two statements: %v, %v", text, tree, err)
		}

		red := tree.Statements[0].Commands[0].Redirects[0]
		if !red.BodyVerified || text[red.Body.Span.Start:red.Body.Span.End] != tc.line+"\ninside\n" {
			t.Fatalf("%q: incorrect body: %+v", text, red)
		}
	}
}

func TestDeclarationHeredocRequiresLineBoundary(t *testing.T) {
	for _, tc := range []struct {
		operator, delimiter, line, closing string
		reject                             bool
	}{
		{"<<", "END", "${x}END", "END", true},
		{"<<-", "END", "\t${x}END", "\tEND", true},
		{"<<", "END", "$(true)END", "END", true},
		{"<<", "'END'", "${x}END", "END", false},
		{"<<-", "END", "\t${x}END more", "\tEND", false},
		{"<<", "END", "${x}", "END", false},
	} {
		body := tc.line + "\ninside\n"
		text := "cat " + tc.operator + tc.delimiter + "\n" + body + tc.closing + "\nafter\n"
		tree, err := shellsyntax.ParseDeclarations(t.Context(), text)
		if tc.reject {
			if failure, ok := errors.AsType[*shellsyntax.Error](err); !ok || failure.Code != "unsupported_declaration_syntax" || tree != nil {
				t.Errorf("%q: ambiguous boundary exposed body statements: %v, %v", text, tree, err)
			}
			continue
		}

		if err != nil || len(tree.Statements) != 2 {
			t.Fatalf("%q: expected two statements: %v, %v", text, tree, err)
		}
		red := tree.Statements[0].Commands[0].Redirects[0]
		if !red.BodyVerified || text[red.Body.Span.Start:red.Body.Span.End] != body {
			t.Fatalf("%q: incorrect body: %+v", text, red)
		}
	}
}
