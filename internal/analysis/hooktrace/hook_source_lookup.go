package hooktrace

import (
	"slices"
	"strings"

	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

// A search over literal program names may leave the result empty or select
// any of the candidates. Keep the source words for dispatch, never a guessed
// PATH or a fabricated absolute pathname for a later string comparison.
func (s *hookSourceState) applyUtilitySearch(loop *shellsyntax.Command, body *shellsyntax.File, root string) bool {
	if !s.explicitBash || len(loop.ForWords) == 0 || len(loop.ForWords) > maxBoundedArrayItems || len(body.Statements) != 4 ||
		s.readonly[loop.ForArguments] || s.kinds[loop.ForArguments].indexedArray() || s.hasFunction("break") || s.hasFunction(builtinCommand) {
		return false
	}

	for _, word := range loop.ForWords {
		name, literal := word.Literal()
		if !literal || s.hasFunction(name) || !hookUtilityCandidate(name) {
			return false
		}
	}

	set, fallback := hookPlainAssignment(body.Statements[0]), hookPlainAssignment(body.Statements[3])
	if set == nil || fallback == nil || set.Name != fallback.Name || set.Name == loop.ForArguments ||
		!hookLocalVariable(set.Name, root) || s.readonly[set.Name] || s.kinds[set.Name].indexedArray() {
		return false
	}

	if value, literal := fallback.Value.Literal(); !literal || value != "" ||
		!s.utilityLookup(set.Value, loop.ForArguments) || !s.lookupBreak(body.Statements[1], body.Statements[2], set.Name) {
		return false
	}

	s.bindValue(loop.ForArguments, "", false)
	s.bindValue(set.Name, "", false)
	s.markVariable(set.Name, hookVariableFact{kind: hookUtilityChoice, utilities: loop})

	return true
}

func hookUtilityCandidate(name string) bool {
	switch name {
	case "py", "cd", "exit", "return", "break", "continue", "shift", "export", "source", "read", builtinUnset, "unalias":
		return false
	}

	return utilityName(name) && !hookSourceLaunch(name) && hookRuntime(name) == "" &&
		!hookSourceOpaqueCommand(name) && !hookSourceKeepsDirectory(name) && !hookBun(name) && !hookUV(name)
}

func utilityName(name string) bool {
	return name != "" && name[0] != '-' && hookVariableName(strings.ReplaceAll(name, "-", "_"))
}

func hookPlainAssignment(stmt *shellsyntax.Statement) *shellsyntax.Assignment {
	cmd := hookSingleCommand(&shellsyntax.File{Statements: []*shellsyntax.Statement{stmt}})
	if cmd == nil || len(cmd.Assignments) != 1 || len(cmd.Words)+len(cmd.Redirects) != 0 || cmd.Declaration != "" {
		return nil
	}

	return &cmd.Assignments[0]
}

// Unalias and unset -f are local to the command substitution. Neither
// must remove functions or aliases from the calling shell.
func (s hookSourceState) utilityLookup(word *shellsyntax.Word, variable string) bool {
	if word == nil || word.Writes || len(word.Parts) != 1 || word.Parts[0].Kind != shellsyntax.PartSubstitution {
		return false
	}

	tree := word.Parts[0].Tree
	if tree == nil || tree.OmittedExecution || len(tree.Statements) != 3 || s.hasFunction("unalias") || s.hasFunction(builtinUnset) {
		return false
	}

	for i, name := range []string{"unalias", builtinUnset, builtinCommand} {
		cmd := hookNamedCommand(tree.Statements[i], name)
		if cmd == nil || !hookKeepsOutput(cmd.Redirects) || !quotedGlobVariable(cmd.Words[len(cmd.Words)-1], variable) ||
			slices.ContainsFunc(cmd.Redirects, func(r *shellsyntax.Redirect) bool { return !hookDiscardedOutput(r) }) {
			return false
		}

		if i == 0 {
			if len(cmd.Words) != 2 {
				return false
			}

			continue
		}

		if len(cmd.Words) != 3 {
			return false
		}

		option, _ := cmd.Words[1].Literal()
		if i == 1 && option != "-f" || i == 2 && option != "-v" {
			return false
		}
	}

	return true
}

func (s hookSourceState) lookupBreak(test, stop *shellsyntax.Statement, name string) bool {
	if test.Next != shellsyntax.AndThen || test.Negated || test.Background || len(test.Commands) != 1 ||
		stop.Next != shellsyntax.OrElse || stop.Negated || !hookKnownStatus(stop, s, "break") {
		return false
	}

	expr, ok := hookBracketExpression(test.Commands[0], s)
	if !ok || len(expr) != 2 || !quotedGlobVariable(expr[1], name) {
		return false
	}

	op, _ := expr[0].Literal()

	return op == "-x"
}

func hookUtilityCall(cmd *shellsyntax.Command, state hookSourceState) []*shellsyntax.Word {
	if state.lookupUnknown || len(cmd.Words) < 2 || len(cmd.Words[0].Parts) != 1 || len(cmd.Assignments) != 0 {
		return nil
	}

	name := cmd.Words[0].Parts[0].Text

	fact := state.kinds[name]
	if fact.kind != hookUtilityChoice || !quotedGlobVariable(cmd.Words[0], name) {
		return nil
	}

	verb, _ := cmd.Words[1].Literal()
	if !utilityName(verb) || slices.ContainsFunc(cmd.Words[2:], func(word *shellsyntax.Word) bool { return !hookTestOperand(word) }) {
		return nil
	}

	return fact.utilities.ForWords
}

func (w *hookSourceWalk) followUtilityChoices(e *File, view source.View, cmd *shellsyntax.Command, choices []*shellsyntax.Word, chain []report.SourceRef, entrypoint bool, state *hookSourceState) bool {
	var merged *hookSourceState

	for _, choice := range choices {
		name, _ := choice.Literal()
		if state.hasFunction(name) || !w.trace.work.Spend(len(cmd.Words)) {
			return w.unverifiedCommand(e, view, cmd, state, "The selected program could not be resolved.")
		}

		call := *cmd
		call.Words = slices.Clone(cmd.Words)
		call.Words[0] = choice
		next := state.clone()
		w.applySimpleCommand(e, view, &call, chain, entrypoint, &next)
		merged = mergeHookPath(merged, next)
	}

	*state = *merged

	return !state.exited && !state.returned && !state.traceBlocked
}
