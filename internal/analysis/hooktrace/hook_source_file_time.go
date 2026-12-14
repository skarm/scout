package hooktrace

import (
	"slices"
	"strings"

	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

// Only retain the absolute-path property. This is not a captured directory
// and must never be used to resolve a script or source operand.
func hookRepositoryRoot(tree *shellsyntax.File, state hookSourceState) bool {
	cmd := hookSingleCommand(tree)
	if cmd == nil || tree.OmittedExecution || state.lookupUnknown || state.hasFunction("git") || len(cmd.Assignments) != 0 ||
		!hookDecimalRedirects(cmd, false) || len(cmd.Words) < 3 {
		return false
	}

	name, _ := cmd.Words[0].Literal()

	args := cmd.Words[1:]
	if len(args) == 4 {
		flag, _ := args[0].Literal()
		if flag != "-C" || !hookTestOperand(args[1]) {
			return false
		}

		args = args[2:]
	}

	action, _ := args[0].Literal()
	mode, _ := args[1].Literal()

	return name == "git" && len(args) == 2 && action == "rev-parse" && mode == "--show-toplevel"
}

func hookAbsoluteList(words []*shellsyntax.Word, state hookSourceState) bool {
	if len(words) != 1 || len(words[0].Parts) == 0 || words[0].Writes || hookWordHasSubstitution(words[0]) {
		return false
	}

	parts := words[0].Parts

	first := parts[0]
	if first.Kind == shellsyntax.PartLiteral {
		return len(parts) == 1 && strings.HasPrefix(first.Text, "/")
	}

	return len(parts) == 2 && first.Kind == shellsyntax.PartParameter && first.Quoted && first.PlainParameter &&
		state.kinds[first.Text].kind == hookRepositoryDirectory &&
		parts[1].Kind == shellsyntax.PartLiteral && strings.HasPrefix(parts[1].Text, "/")
}

// Check both stat dialects. The file is a single absolute operand, so its
// contents cannot specify a different output format.
func hookTimeProducer(word *shellsyntax.Word, file string, state hookSourceState) bool {
	if word == nil || word.Writes || len(word.Parts) != 1 || word.Parts[0].Kind != shellsyntax.PartSubstitution || state.hasFunction("stat") {
		return false
	}

	tree := word.Parts[0].Tree
	if tree == nil || tree.OmittedExecution || len(tree.Statements) == 0 || len(tree.Statements) > 2 {
		return false
	}

	for i, stmt := range tree.Statements {
		if len(stmt.Commands) != 1 || stmt.Background || stmt.Negated || stmt.Next == shellsyntax.Background ||
			i == 0 && len(tree.Statements) == 2 && stmt.Next != shellsyntax.OrElse {
			return false
		}

		cmd := stmt.Commands[0]
		if len(cmd.Words) != 4 || len(cmd.Assignments) != 0 || !quotedGlobVariable(cmd.Words[3], file) || !hookDecimalRedirects(cmd, false) {
			return false
		}

		name, _ := cmd.Words[0].Literal()
		flag, _ := cmd.Words[1].Literal()
		format, _ := cmd.Words[2].Literal()

		if name != "stat" || !(flag == "-c" && format == "%Y" || flag == "-f" && format == "%m") {
			return false
		}
	}

	return true
}

// Require a rejection arm in addition to the known timestamp producer.
// A locale-dependent range alone cannot prove arbitrary input is numeric.
func hookTimeGuard(view source.View, stmt *shellsyntax.Statement, name string, state hookSourceState) bool {
	if !hookNumericCaseStatement(stmt) || hookAndOrLink(stmt.Next) {
		return false
	}

	cmd := stmt.Commands[0]
	if !hookPlainCompound(cmd) || cmd.Case == nil || len(cmd.Case.Patterns) != 1 || len(cmd.Case.Patterns[0]) != 2 ||
		len(cmd.Alternatives) != 2 || len(cmd.Alternatives[1].Statements) != 0 || len(cmd.Alternatives[0].Statements) != 1 {
		return false
	}

	word := cmd.Case.Word

	arm := cmd.Alternatives[0].Statements[0]
	if len(word.Parts) != 1 || !word.Parts[0].PlainParameter || word.Parts[0].Text != name || arm.Negated || !hookKnownStatus(arm, state, "continue") {
		return false
	}

	patterns := cmd.Case.Patterns[0]
	empty, known := patterns[0].Literal()
	span := patterns[1].Span
	raw := view.Text()[span.Start:span.End]

	return known && empty == "" && (raw == "*[!0-9]*" || raw == "*[!0123456789]*")
}

func guardedFileTime(view source.View, stmts []*shellsyntax.Statement, file string, state hookSourceState) *shellsyntax.Assignment {
	if len(stmts) < 5 || !hookLoopFallthrough(stmts[0], stmts[1], state) || !hookLoopFallthrough(stmts[2], stmts[3], state) {
		return nil
	}

	test, ok := hookBracketExpression(stmts[0].Commands[0], state)
	if !ok || len(test) != 2 || !quotedGlobVariable(test[1], file) {
		return nil
	}

	op, _ := test[0].Literal()

	producer := stmts[2].Commands[0]
	if op != "-f" || len(producer.Assignments) != 1 || len(producer.Words)+len(producer.Redirects) != 0 || producer.Declaration != "" {
		return nil
	}

	stamp := &producer.Assignments[0]
	if !hookTimeProducer(stamp.Value, file, state) || !hookTimeGuard(view, stmts[4], stamp.Name, state) {
		return nil
	}

	return stamp
}

// The timestamp proof only holds between the validation and the first
// calculation. Other operands must survive arbitrary iterations. No
// timestamp or derived result is assumed initialized after a zero-trip loop.
func (w *hookSourceWalk) applyFileTimeLoop(e *File, view source.View, cmd *shellsyntax.Command, state *hookSourceState, chain []report.SourceRef) bool {
	stmts := cmd.Alternatives[0].Statements
	if len(stmts) < 6 || !hookAbsoluteList(cmd.ForWords, *state) {
		return false
	}

	stamp := guardedFileTime(view, stmts, cmd.ForArguments, *state)

	result := hookPlainAssignment(stmts[5])
	if stamp == nil || result == nil {
		return false
	}

	operands := arithmeticOperands(result.Value)
	if operands == nil {
		return false
	}

	root := pluginRootParameters[w.scope.Host]

	effects := hookLoopEffects{writes: []string{cmd.ForArguments, stamp.Name, result.Name}}
	if slices.ContainsFunc(effects.writes, func(name string) bool {
		return !hookLocalVariable(name, root) || state.readonly[name] || state.kinds[name].indexedArray()
	}) ||
		!w.hookReadLoopWrites(&shellsyntax.File{Statements: stmts[6:]}, &effects, *state, root) {
		return false
	}

	next := state.clone()
	effects.forgetWrites(&next)
	iteration := next.clone()
	iteration.markDecimal(stamp.Name)

	if !w.safeArithmeticOperands(operands, iteration) {
		return false
	}

	w.traceReadLoopBody(e, view, cmd.Alternatives[0], next, chain)
	*state = next

	return true
}
