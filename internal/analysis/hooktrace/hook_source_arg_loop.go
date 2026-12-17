package hooktrace

import (
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

const (
	maxBoundedArrayItems   = 8
	maxPositionalCaseItems = 16
)

func (w *hookSourceWalk) applyArgumentLoop(e *File, view source.View, cmd *shellsyntax.Command, state *hookSourceState, chain []report.SourceRef) bool {
	root := pluginRootParameters[w.scope.Host]
	if state.lookupUnknown || !hookLocalVariable(cmd.ForArguments, root) || len(cmd.Redirects) != 0 || len(cmd.Alternatives) != 2 {
		return false
	}

	if slice := cmd.ForArraySlice; slice != nil &&
		(!hookLocalVariable(slice.Name, root) || slice.OffsetVariable != "" && !w.decimalBinding(slice.OffsetVariable, *state)) {
		return false
	}

	body := cmd.Alternatives[0]
	if state.applyUtilitySearch(cmd, body, root) {
		return true
	}

	// The empty list never evaluates the body, even if a substitution
	// could otherwise be inspected without simulating the loop.
	if state.explicitBash && cmd.ForArray != "" && state.kinds[cmd.ForArray].fixedArraySize == 1 {
		return true
	}

	if cmd.ForPositional && w.applyPositionalCases(e, view, cmd.ForArguments, body, state, chain) {
		return true
	}

	// A runtime can be used solely inside a substitution. Preserve its
	// identity before the general loop summary forgets the loop variable.
	if w.applyRuntimeLoop(e, view, cmd, state, chain) {
		return true
	}

	effects := hookLoopEffects{writes: []string{cmd.ForArguments}}
	if !w.hookReadLoopWrites(body, &effects, *state, root) {
		if w.applyFileTimeLoop(e, view, cmd, state, chain) {
			return true
		}

		if hookAppendsFileArgument(body, cmd.ForArguments, *state) {
			// A glob can produce zero or many names. Existing arguments
			// remain a valid prefix, but the final length is unknown.
			w.traceSubstitutions(e, view, cmd, *state, chain)
			state.positional.exact = false
			state.bindValue(cmd.ForArguments, "", false)

			return true
		}

		if w.applyBoundedLoop(e, view, cmd, state, chain) {
			return true
		}

		if name := hookReadCallbackName(body); cmd.ForArray != "" && name != "" && state.kinds[cmd.ForArray].indexedArray() {
			if _, known := state.singleFunction(name); known {
				return w.traceLoopInvariant(e, view, cmd, body, []string{cmd.ForArguments}, state, chain)
			}
		}

		if cmd.ForArray != "" && (hookSingleCaseBody(body) || hookArrayDataBody(body, *state, root) || hookArrayCallbackTest(body, *state)) {
			return w.traceLoopInvariant(e, view, cmd, body, []string{cmd.ForArguments}, state, chain)
		}

		callback := hookFileCallbackBody(body, cmd.ForArguments, *state)

		return callback != nil && w.traceLoopInvariant(e, view, cmd, callback, []string{cmd.ForArguments}, state, chain, builtinBracketTest, "continue")
	}

	w.traceSubstitutions(e, view, cmd, *state, chain)

	effects.forgetWrites(state)

	// The list may contain runtime arguments or glob results. Analyze all
	// loop bodies with the bindings they can change forgotten.
	w.traceReadLoopBody(e, view, body, *state, chain)

	return true
}

func hookAppendsFileArgument(body *shellsyntax.File, name string, state hookSourceState) bool {
	if len(body.Statements) != 2 || state.hasFunction(builtinSet) {
		return false
	}

	guard, appendArg := body.Statements[0], body.Statements[1]
	if guard.Next != shellsyntax.AndThen || guard.Negated || guard.Background || len(guard.Commands) != 1 {
		return false
	}

	test, ok := hookBracketExpression(guard.Commands[0], state)
	if !ok || len(test) != 2 || !quotedGlobVariable(test[1], name) {
		return false
	}

	op, _ := test[0].Literal()

	set := hookNamedCommand(appendArg, builtinSet)
	if (op != "-r" && op != "-f") || set == nil || len(set.Redirects) != 0 || len(set.Words) != 4 {
		return false
	}

	sep, _ := set.Words[1].Literal()

	return sep == "--" && hookQuotedPositionalSpread(set.Words[2]) && quotedGlobVariable(set.Words[3], name)
}

// A callback in an assignment test runs in a substitution before either
// arm of the if. Its output is unknown, but its local changes are isolated.
func hookArrayCallbackTest(body *shellsyntax.File, state hookSourceState) bool {
	cond := hookSingleCommand(body)
	if cond == nil || !cond.ExclusiveBranches || cond.Prelude == nil || len(cond.Prelude.Statements) != 1 {
		return false
	}

	stmt := cond.Prelude.Statements[0]
	if len(stmt.Commands) != 1 || stmt.Background || stmt.Next == shellsyntax.Background {
		return false
	}

	test := stmt.Commands[0]
	if len(test.Words)+len(test.Redirects) != 0 || len(test.Assignments) != 1 {
		return false
	}

	value := test.Assignments[0].Value
	if value == nil || len(value.Parts) != 1 || value.Parts[0].Kind != shellsyntax.PartSubstitution || value.Parts[0].Tree == nil {
		return false
	}

	_, known := state.singleFunction(hookReadCallbackName(value.Parts[0].Tree))

	return known
}

// Assignments may rely on a count computed earlier in the same iteration.
// Let the bounded fixed-point walk verify their order and the zero-trip path.
func hookArrayDataBody(body *shellsyntax.File, state hookSourceState, root string) bool {
	for _, stmt := range body.Statements {
		if len(stmt.Commands) != 1 || stmt.Background || stmt.Next == shellsyntax.Background || stmt.Negated {
			return false
		}

		cmd := stmt.Commands[0]
		if len(cmd.Redirects) != 0 || cmd.Declaration != "" {
			return false
		}

		if len(cmd.Words) == 0 && len(cmd.Assignments) == 1 && hookLocalVariable(cmd.Assignments[0].Name, root) ||
			hookReadOnlyBracket(cmd, state) {
			continue
		}

		if len(cmd.Words) != 2 || len(cmd.Words[1].Parts) != 1 || cmd.Words[1].Parts[0].Kind != shellsyntax.PartParameterAssignDefault {
			return false
		}
	}

	return true
}

func (w *hookSourceWalk) applyRuntimeLoop(e *File, view source.View, cmd *shellsyntax.Command, state *hookSourceState, chain []report.SourceRef) bool {
	if len(cmd.ForWords) == 0 || w.boundedArrayDepth >= 2 || state.readonly[cmd.ForArguments] || state.kinds[cmd.ForArguments].indexedArray() {
		return false
	}

	words := cmd.ForWords
	unknownPreference := false

	if optional := optionalRuntime(view, words[0]); optional != "" {
		preferred, known := state.parameter(optional)
		if known && preferred != "" {
			return false
		}

		unknownPreference = !known
		words = words[1:]
	}

	args := w.arguments(words, *state)
	if !args.exact || len(args.values) != len(words) ||
		!slices.ContainsFunc(args.values, func(arg hookSourceArgument) bool {
			return arg.known && (hookRuntime(arg.value) != "" || hookUV(arg.value))
		}) {
		return false
	}

	w.traceSubstitutions(e, view, cmd, *state, chain)

	w.boundedArrayDepth++
	defer func() { w.boundedArrayDepth-- }()

	if unknownPreference {
		w.commandGap(e, view, cmd.Span, "hook_source_control_unverified", "The optional interpreter supplied by the environment remains unverified.")
	}

	w.runRuntimeChoices(e, view, cmd, state, chain, args)

	return true
}

func (w *hookSourceWalk) runRuntimeChoices(e *File, view source.View, cmd *shellsyntax.Command, state *hookSourceState, chain []report.SourceRef, args hookSourceArguments) {
	body := cmd.Alternatives[0]
	stmts := body.Statements
	stopOnSuccess := len(stmts) == 2 && stmts[0].Next == shellsyntax.AndThen && !stmts[1].Negated &&
		hookKnownStatus(stmts[1], *state, "break")

	var finished *hookSourceState

	// The loop evaluates the entire list before running its first iteration.
	for _, arg := range args.values {
		state.bindValue(cmd.ForArguments, arg.value, arg.known)

		if stopOnSuccess && !state.hasFunction("break") {
			// A terminal "try && break" advances only on failure. Merge
			// completed paths after inspecting the remaining candidates.
			out := w.andOr(e, view, stmts[:1], *state, chain, false)
			if out.success != nil {
				finished = mergeHookPath(finished, *out.success)
			}

			if out.stopped != nil {
				finished = mergeHookPath(finished, *out.stopped)
			}

			if out.failure == nil {
				*state = *finished
				return
			}

			*state = *out.failure
		} else {
			*state = w.commands(e, view, body, *state, chain, false)
		}

		if state.exited || state.returned || state.traceBlocked || state.lookupUnknown {
			break
		}
	}

	if finished != nil {
		*state = state.join(*finished)
	}
}

// ${name:+"$name"} contributes no word when name is unset or empty.
func optionalRuntime(view source.View, word *shellsyntax.Word) string {
	if !word.Expands || word.Writes || len(word.Parts) != 1 {
		return ""
	}

	raw := view.Text()[word.Span.Start:word.Span.End]

	name, _, ok := strings.Cut(strings.TrimPrefix(raw, "${"), ":+")
	if !ok || !hookVariableName(name) || raw != "${"+name+`:+"$`+name+`"}` {
		return ""
	}

	return name
}

// An early file guard and trailing continue only skip the rest of the current
// iteration. Trace the callback with an unknown filename on the passing path.
func hookFileCallbackBody(body *shellsyntax.File, variable string, state hookSourceState) *shellsyntax.File {
	if len(body.Statements) != 4 {
		return nil
	}

	guard, skip, call, fallback := body.Statements[0], body.Statements[1], body.Statements[2], body.Statements[3]
	if !hookLoopFallthrough(guard, skip, state) || !hookLoopFallthrough(call, fallback, state) {
		return nil
	}

	test := guard.Commands[0]
	if len(test.Words) != 4 || !hookReadOnlyBracket(test, state) || !quotedGlobVariable(test.Words[2], variable) {
		return nil
	}

	operator, _ := test.Words[1].Literal()
	if operator != "-f" {
		return nil
	}

	invoke := *call
	invoke.Next = ""
	callback := &shellsyntax.File{Statements: []*shellsyntax.Statement{&invoke}}

	if _, known := state.singleFunction(hookReadCallbackName(callback)); !known {
		return nil
	}

	return callback
}

func hookLoopFallthrough(stmt, fallback *shellsyntax.Statement, state hookSourceState) bool {
	return !stmt.Negated && !stmt.Background && stmt.Next == shellsyntax.OrElse && len(stmt.Commands) == 1 &&
		!fallback.Negated && !hookAndOrLink(fallback.Next) && hookKnownStatus(fallback, state, "continue")
}

func hookSingleCaseBody(body *shellsyntax.File) bool {
	if len(body.Statements) != 1 {
		return false
	}

	stmt := body.Statements[0]
	if stmt.Background || stmt.Negated || hookAndOrLink(stmt.Next) || len(stmt.Commands) != 1 {
		return false
	}

	cmd := stmt.Commands[0]

	return hookPlainCompound(cmd) && cmd.Case != nil && hookStaticCasePatterns(cmd.Case)
}

// A quoted array supplies only its length. A short list of decimal
// literals also supplies the exact index for each iteration.
func boundedLoopValues(cmd *shellsyntax.Command, state *hookSourceState) ([]string, bool) {
	var values [maxBoundedArrayItems]string

	if len(cmd.ForWords) == 0 {
		count := state.kinds[cmd.ForArray].fixedArraySize - 1
		if count < 0 || count > len(values) {
			return nil, false
		}

		return values[:count], true
	}

	if len(cmd.ForWords) > len(values) || state.readonly[cmd.ForArguments] || state.kinds[cmd.ForArguments].indexedArray() {
		return nil, false
	}

	for i, word := range cmd.ForWords {
		value, literal := word.Literal()
		if !literal || len(value) > maxHookSourceValue || !decimalDigits(value) {
			return nil, false
		}

		values[i] = value
	}

	return values[:len(cmd.ForWords)], true
}

func (w *hookSourceWalk) applyBoundedLoop(e *File, view source.View, cmd *shellsyntax.Command, state *hookSourceState, chain []report.SourceRef) bool {
	if !state.explicitBash || w.boundedArrayDepth >= 2 {
		return false
	}

	values, ok := boundedLoopValues(cmd, state)
	if !ok {
		return false
	}

	w.boundedArrayDepth++
	defer func() { w.boundedArrayDepth-- }()

	for _, value := range values {
		state.bindValue(cmd.ForArguments, value, value != "")
		*state = w.commands(e, view, cmd.Alternatives[0], *state, chain, false)

		if state.exited || state.returned || state.traceBlocked || state.lookupUnknown {
			break
		}
	}

	return true
}

// A finite argv permits resolving an option loop without treating every arm
// as reachable. Validate all selected arms before updating caller bindings.
func (w *hookSourceWalk) applyPositionalCases(e *File, view source.View, name string, body *shellsyntax.File, state *hookSourceState, chain []report.SourceRef) bool {
	args := state.positional
	if !args.exact || len(args.values) > maxPositionalCaseItems {
		return false
	}

	if len(args.values) == 0 {
		return true
	}

	selection := positionalCase(body, name)
	if selection == nil {
		return false
	}

	arms := make([]*shellsyntax.File, 0, len(args.values))
	root := pluginRootParameters[w.scope.Host]

	for _, arg := range args.values {
		if !arg.known || strings.IndexByte(arg.value, 0) >= 0 {
			return false
		}

		arm, resolved := w.positionalCaseArm(view, selection, arg.value)
		if !resolved || !w.plainOptionArm(arm, *state, root, nil) {
			return false
		}

		arms = append(arms, arm)
	}

	for i, arm := range arms {
		state.bindValue(name, args.values[i].value, true)
		*state = w.commands(e, view, arm, *state, chain, false)
	}

	return true
}

// Model a finite shift loop when each selected arm consumes a known number of arguments.
func (w *hookSourceWalk) applyShiftCaseLoop(e *File, view source.View, cmd *shellsyntax.Command, state *hookSourceState, chain []report.SourceRef) bool {
	args := state.positional
	tested, maySplit := hookPositionalLoopTest(cmd.Prelude, *state)

	if cmd.Until || !hookPlainCompound(cmd) || !tested {
		return false
	}

	body := cmd.Alternatives[0]
	if len(body.Statements) == 2 && !args.exact {
		first, last := body.Statements[0], body.Statements[1]
		if first.Next == shellsyntax.Background || hookAndOrLink(first.Next) || hookAndOrLink(last.Next) || !hookKnownStatus(last, *state, "shift") {
			return false
		}

		selection := positionalCase(&shellsyntax.File{Statements: body.Statements[:1]}, "1")

		return selection != nil && w.summarizeShiftCaseLoop(selection, state, true)
	}

	selection := positionalCase(body, "1")
	if selection == nil {
		return false
	}

	if !args.exact || len(args.values) > maxPositionalCaseItems || slices.ContainsFunc(args.values, func(arg hookSourceArgument) bool { return !arg.known }) {
		return w.summarizeShiftCaseLoop(selection, state, false)
	}

	root := pluginRootParameters[w.scope.Host]
	arms := make([]*shellsyntax.File, 0, len(args.values))

	for i := 0; i < len(args.values); {
		arm, consumed := w.shiftCaseArm(view, selection, args.values[i], *state, root)
		if consumed == 0 || consumed > len(args.values)-i {
			return false
		}

		arms = append(arms, arm)
		i += consumed
	}

	var earlyExit *hookSourceState

	for _, arm := range arms {
		if maySplit {
			// A changed IFS can make the unquoted count test fail early.
			earlyExit = mergeHookPath(earlyExit, state.clone())
		}

		*state = w.commands(e, view, arm, *state, chain, false)
	}

	if earlyExit != nil {
		*state = state.join(*earlyExit)
	}

	return true
}

// Unknown argv can select any arm. Keep unrelated bindings only when each
// continuing arm contains only data assignments and argument shifts.
// A shared shift follows the case, so an arm can omit its own shift.
func (w *hookSourceWalk) summarizeShiftCaseLoop(selection *shellsyntax.Command, state *hookSourceState, sharedShift bool) bool {
	if state.lookupUnknown || state.hasFunction("shift") || !hookStaticCasePatterns(selection.Case) {
		return false
	}

	root := pluginRootParameters[w.scope.Host]
	effects := hookLoopEffects{}

	for _, arm := range selection.Alternatives[:len(selection.Case.Patterns)] {
		if !w.trace.work.Spend(1) {
			return false
		}

		if sharedShift && hookOptionErrorExit(arm, *state) {
			continue
		}

		prefix := hookShiftLoopPrefix(arm, *state)
		if sharedShift && prefix == nil {
			prefix = arm
		}

		if prefix == nil || !w.plainOptionArm(prefix, *state, root, &effects) {
			return false
		}
	}

	effects.forgetWrites(state)
	state.positional = hookSourceArguments{}

	return true
}

// A terminal usage error cannot contribute bindings to later iterations.
// Permit only an optional diagnostic on stderr and a literal exit status.
func hookOptionErrorExit(arm *shellsyntax.File, state hookSourceState) bool {
	stmts := arm.Statements
	if len(stmts) == 0 || len(stmts) > 2 || state.hasFunction("exit") {
		return false
	}

	last := stmts[len(stmts)-1]
	cmd, ok := SimpleShellCommand(&shellsyntax.File{Statements: []*shellsyntax.Statement{last}})

	if !ok || last.Background || last.Negated || len(cmd.Words) != 2 || !hookLiteralDecimal(cmd.Words[1]) {
		return false
	}

	name, _ := cmd.Words[0].Literal()
	if name != "exit" {
		return false
	}

	if len(stmts) == 1 {
		return true
	}

	msg := stmts[0]
	if msg.Negated || msg.Background || msg.Next == shellsyntax.Background || hookAndOrLink(msg.Next) || len(msg.Commands) != 1 {
		return false
	}

	echo := msg.Commands[0]
	if len(echo.Words) != 2 || len(echo.Assignments) != 0 || len(echo.Redirects) != 1 || !hookTestOperand(echo.Words[1]) || state.hasFunction(builtinEcho) {
		return false
	}

	verb, _ := echo.Words[0].Literal()
	red := echo.Redirects[0]

	return verb == builtinEcho && red.Op == shellsyntax.RedirectDuplicateOutput && red.FD != shellsyntax.StderrFD && hookDiscardedOutput(red)
}

func hookShiftLoopPrefix(arm *shellsyntax.File, state hookSourceState) *shellsyntax.File {
	stmts := arm.Statements
	if len(stmts) == 0 {
		return nil
	}

	last := stmts[len(stmts)-1]
	if !last.Negated && !hookAndOrLink(last.Next) && hookKnownStatus(last, state, "break") {
		stmts = stmts[:len(stmts)-1]
		if len(stmts) == 0 {
			return nil
		}

		last = stmts[len(stmts)-1]
	}

	if last.Background || last.Next == shellsyntax.Background || last.Negated || hookAndOrLink(last.Next) ||
		len(last.Commands) != 1 || hookShiftCount(last.Commands[0]) == 0 {
		return nil
	}

	return &shellsyntax.File{Statements: stmts[:len(stmts)-1]}
}

func (w *hookSourceWalk) shiftCaseArm(view source.View, selection *shellsyntax.Command, arg hookSourceArgument, state hookSourceState, root string) (*shellsyntax.File, int) {
	if !arg.known || strings.IndexByte(arg.value, 0) >= 0 {
		return nil, 0
	}

	arm, known := w.positionalCaseArm(view, selection, arg.value)
	if !known || len(arm.Statements) == 0 {
		return nil, 0
	}

	i := len(arm.Statements) - 1
	stmt := arm.Statements[i]

	if stmt.Background || stmt.Next == shellsyntax.Background || stmt.Negated || hookAndOrLink(stmt.Next) || len(stmt.Commands) != 1 ||
		state.lookupUnknown || state.hasFunction("shift") {
		return nil, 0
	}

	count := hookShiftCount(stmt.Commands[0])
	if count == 0 || !w.plainOptionArm(&shellsyntax.File{Statements: arm.Statements[:i]}, state, root, nil) {
		return nil, 0
	}

	return arm, count
}

func hookShiftCount(cmd *shellsyntax.Command) int {
	if len(cmd.Words) == 0 || len(cmd.Words) > 2 || len(cmd.Assignments) != 0 || len(cmd.Redirects) != 0 {
		return 0
	}

	name, _ := cmd.Words[0].Literal()
	if name != "shift" {
		return 0
	}

	if len(cmd.Words) == 1 {
		return 1
	}

	value, literal := cmd.Words[1].Literal()
	if !literal || !decimalDigits(value) {
		return 0
	}

	count, err := strconv.Atoi(value)
	if err != nil {
		return 0
	}

	return count
}

func hookPositionalLoopTest(t *shellsyntax.File, state hookSourceState) (recognized, maySplit bool) {
	if len(t.Statements) != 1 {
		return false, false
	}

	stmt := t.Statements[0]
	if stmt.Background || stmt.Negated || hookAndOrLink(stmt.Next) || len(stmt.Commands) != 1 {
		return false, false
	}

	test := stmt.Commands[0]

	if test.PositionalNonempty && hookPlainCompound(test) {
		return true, false
	}

	expr, ok := hookBracketExpression(test, state)
	if !ok || len(expr) != 3 || len(test.Redirects) != 0 {
		return false, false
	}

	left := expr[0]
	if left.Writes || left.Expands || len(left.Parts) != 1 || left.Parts[0].Kind != shellsyntax.PartParameter || left.Parts[0].Text != "#" {
		return false, false
	}

	op, _ := expr[1].Literal()
	right, _ := expr[2].Literal()

	return op == "-gt" && right == "0", !left.Parts[0].Quoted
}

func positionalCase(body *shellsyntax.File, name string) *shellsyntax.Command {
	if len(body.Statements) != 1 {
		return nil
	}

	stmt := body.Statements[0]
	if len(stmt.Commands) != 1 || stmt.Background || stmt.Negated {
		return nil
	}

	cmd := stmt.Commands[0]
	if cmd.Case == nil || !hookPlainCompound(cmd) || !quotedGlobVariable(cmd.Case.Word, name) {
		return nil
	}

	return cmd
}

func (w *hookSourceWalk) positionalCaseArm(view source.View, cmd *shellsyntax.Command, value string) (*shellsyntax.File, bool) {
	for i, choices := range cmd.Case.Patterns {
		for _, pattern := range choices {
			if !w.trace.work.Spend(1) {
				return nil, false
			}

			match, known := casePattern(view, pattern, value)
			if !known {
				return nil, false
			}

			if match {
				return cmd.Alternatives[i], true
			}
		}
	}

	return cmd.Alternatives[len(cmd.Case.Patterns)], true
}

func (w *hookSourceWalk) plainOptionArm(arm *shellsyntax.File, state hookSourceState, root string, effects *hookLoopEffects) bool {
	for _, stmt := range arm.Statements {
		if !w.trace.work.Spend(1) || len(stmt.Commands) != 1 || stmt.Background || stmt.Negated || hookAndOrLink(stmt.Next) {
			return false
		}

		if hookKnownStatus(stmt, state, builtinNoop) {
			continue
		}

		cmd := stmt.Commands[0]
		if cmd.ExclusiveBranches && hookPlainCompound(cmd) && hookOptionGuard(cmd.Prelude, state, effects) {
			for _, branch := range cmd.Alternatives {
				if !w.plainOptionArm(branch, state, root, effects) {
					return false
				}
			}

			continue
		}

		if len(cmd.Assignments) == 0 || len(cmd.Words) != 0 || len(cmd.Redirects) != 0 ||
			cmd.Declaration != "" || hookCommandWritesDuringExpansion(cmd) {
			return false
		}

		for _, assignment := range cmd.Assignments {
			if !hookLocalVariable(assignment.Name, root) {
				return false
			}
		}

		if effects != nil && (hookLoopSubstitutions(cmd) || !w.recordLoopWrites(cmd, effects, state, root)) {
			return false
		}
	}

	return true
}

func hookOptionGuard(prelude *shellsyntax.File, state hookSourceState, effects *hookLoopEffects) bool {
	if prelude == nil || len(prelude.Statements) != 1 {
		return false
	}

	stmt := prelude.Statements[0]
	if stmt.Background || stmt.Next == shellsyntax.Background || len(stmt.Commands) != 1 {
		return false
	}

	cmd := stmt.Commands[0]

	return hookReadOnlyBracket(cmd, state) && (effects == nil || !hookLoopSubstitutions(cmd))
}

func hookStaticCasePatterns(selection *shellsyntax.CaseSelection) bool {
	for _, patterns := range selection.Patterns {
		for _, pattern := range patterns {
			if !hookStaticCasePattern(pattern) {
				return false
			}
		}
	}

	return true
}

func hookStaticCasePattern(pattern *shellsyntax.Word) bool {
	return !pattern.Writes && !slices.ContainsFunc(pattern.Parts, func(part shellsyntax.Part) bool {
		switch part.Kind {
		case shellsyntax.PartLiteral, shellsyntax.PartParameter, shellsyntax.PartParameterDefaultDot, shellsyntax.PartParameterDefaultEmpty, shellsyntax.PartParameterTrimNewline,
			shellsyntax.PartParameterScriptDir, shellsyntax.PartParameterReplaceAll, shellsyntax.PartParameterBashSource:
			return false
		default:
			return true
		}
	})
}

func (w *hookSourceWalk) replaceArguments(words []*shellsyntax.Word, state *hookSourceState) bool {
	if state.lookupUnknown || len(words) == 0 {
		return false
	}

	separator, _ := words[0].Literal()
	if separator != "--" {
		return false
	}

	// Following words are operands even when their runtime contents start
	// with a dash. A splitting expansion leaves the resulting argv unknown.
	state.positional = w.arguments(words[1:], *state)

	return true
}
