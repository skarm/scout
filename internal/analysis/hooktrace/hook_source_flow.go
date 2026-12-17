package hooktrace

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

// Branches of a single walk share maps until the first write.
// A common version also lets a join skip two identical map traversals.
type hookMapVersion struct {
	shared bool
}

// vars and kinds describe one binding and are always detached together.
func (s *hookSourceState) prepareBindingWrite() bool {
	if v := s.bindingVersion; v != nil {
		if !v.shared {
			return true
		}

		if !s.work.Spend(len(s.vars) + len(s.kinds)) {
			*s = s.blockTrace()
			return false
		}

		s.vars = maps.Clone(s.vars)
		s.kinds = maps.Clone(s.kinds)
	}

	s.bindingVersion = &hookMapVersion{}

	return true
}

func (s hookSourceState) clone() hookSourceState {
	// Charge the state copy, shared table reference and each copied entry.
	if !s.work.Spend(1 + min(1, len(s.vars)+len(s.kinds)) + len(s.locals) + len(s.readonly) + min(1, len(s.functions)) + len(s.trapFunctions)) {
		return hookSourceState{work: s.work}.blockTrace()
	}

	if s.bindingVersion != nil {
		s.bindingVersion.shared = true
	} else if len(s.vars)+len(s.kinds) != 0 {
		// A pre-populated state without a version cannot be shared.
		if !s.work.Spend(len(s.vars) + len(s.kinds)) {
			return s.blockTrace()
		}

		s.vars, s.kinds = maps.Clone(s.vars), maps.Clone(s.kinds)
		s.bindingVersion = &hookMapVersion{}
	}

	s.locals = maps.Clone(s.locals)

	s.readonly = maps.Clone(s.readonly)
	if s.functionVersion != nil {
		s.functionVersion.shared = true
	} else if s.functions != nil {
		if !s.work.Spend(len(s.functions)) {
			return s.blockTrace()
		}

		s.functions = maps.Clone(s.functions)
		s.functionVersion = &hookMapVersion{}
	}

	s.trapFunctions = maps.Clone(s.trapFunctions)

	return s
}

func (s hookSourceState) child() hookSourceState {
	s = s.clone()
	s.returned, s.returns = false, nil

	return s
}

func (s hookSourceState) resume(caller hookSourceState) hookSourceState {
	if s.returns != nil {
		if s.exited || s.traceBlocked {
			s = s.returns.clone()
		} else {
			s = s.joinBindings(*s.returns)
		}
	}

	s.returned, s.returns = false, caller.returns

	return s
}

func (s hookSourceState) join(other hookSourceState) hookSourceState {
	if s.work.Stopped() {
		return hookSourceState{work: s.work}.blockTrace()
	}

	returns := s.returns
	if other.returns != nil && other.returns != returns {
		returns = mergeHookReturn(returns, other.returns.clone())
	}

	s.returns, other.returns = returns, returns
	switch {
	case s.traceBlocked != other.traceBlocked:
		// The blocked branch already leaves a coverage diagnostic. Its
		// unknown state cannot invalidate a separately traced path.
		if s.traceBlocked {
			return other
		}

		return s
	case s.exited != other.exited:
		if s.exited {
			return other
		}

		return s
	case s.returned != other.returned:
		if s.returned {
			s, other = other, s
		}

		s.returns = mergeHookReturn(returns, other)

		return s
	default:
		return s.joinBindings(other)
	}
}

func mergeHookReturn(previous *hookSourceState, next hookSourceState) *hookSourceState {
	next.returns = nil
	if previous != nil {
		next = next.joinBindings(*previous)
	}

	return &next
}

func (s hookSourceState) joinBindings(other hookSourceState) hookSourceState {
	// Reserve all map passes before mutating either branch's bindings.
	cost := len(other.trapFunctions) + len(other.readonly)

	mergeBindings := s.bindingVersion == nil || s.bindingVersion != other.bindingVersion
	if mergeBindings {
		cost += len(s.vars) + len(s.kinds)
	}

	mergeFunctions := s.functionVersion != other.functionVersion || s.functionVersion == nil && (s.functions != nil || other.functions != nil)
	if mergeFunctions {
		cost += len(s.functions) + len(other.functions)
	}

	if !s.lookupUnknown && !other.lookupUnknown && s.locals != nil && other.locals != nil {
		cost += len(s.locals) + len(other.locals)
	}

	if !s.work.Spend(cost) {
		return hookSourceState{work: s.work}.blockTrace()
	}

	if mergeFunctions && !s.prepareFunctionWrite() {
		return s
	}

	if s.cwd != other.cwd {
		s.cwd = ""
	}

	if s.scriptPath != other.scriptPath {
		s.scriptPath = ""
	}

	if s.sourcePath != other.sourcePath {
		s.sourcePath = ""
	}

	s.explicitBash = s.explicitBash && other.explicitBash
	s.noglob = s.noglob && other.noglob
	s.hookOutput = s.hookOutput && other.hookOutput

	if !slices.Equal(s.positional.values, other.positional.values) {
		s.positional = hookSourceArguments{}
	} else {
		s.positional.exact = s.positional.exact && other.positional.exact
	}

	s.lookupUnknown = s.lookupUnknown || other.lookupUnknown

	s.rootUnknown = s.rootUnknown || other.rootUnknown

	s.trapCommands |= other.trapCommands
	if s.trapFunctions == nil {
		s.trapFunctions = maps.Clone(other.trapFunctions)
	} else {
		maps.Copy(s.trapFunctions, other.trapFunctions)
	}

	if mergeBindings {
		s.joinVariables(other)
	}

	if mergeFunctions {
		s.joinFunctions(other)
	}

	s.joinLocals(other)
	s.joinReadonly(other.readonly)

	return s
}

func (s *hookSourceState) joinVariables(other hookSourceState) {
	// Intersect directly into new maps when the original is still used
	// by a sibling branch. This avoids copying entries only to delete them.
	values, kinds := s.vars, s.kinds
	if s.bindingVersion != nil && s.bindingVersion.shared {
		s.vars = make(map[string]string, min(len(values), len(other.vars)))
		s.kinds = make(map[string]hookVariableFact, min(len(kinds), len(other.kinds)))
	}

	s.bindingVersion = &hookMapVersion{}

	for key, value := range values {
		if next, ok := other.vars[key]; ok && next == value {
			s.vars[key] = value
		} else {
			delete(s.vars, key)
		}
	}

	for key, kind := range kinds {
		next := other.kinds[key]
		if merged, known := mergeNotifierOptions(kind, next); known {
			s.kinds[key] = merged
		} else if kind.indexedArray() && next.indexedArray() {
			s.kinds[key] = kind.joinArray(next)
		} else if next == kind {
			s.kinds[key] = kind
		} else {
			delete(s.kinds, key)
		}
	}
}

func (s *hookSourceState) joinReadonly(other map[string]bool) {
	if s.readonly == nil {
		s.readonly = maps.Clone(other)
		return
	}

	maps.Copy(s.readonly, other)

	if len(s.readonly) > maxHookLocals {
		*s = s.opaque()
	}
}

func (s *hookSourceState) joinFunctions(other hookSourceState) {
	for name, definitions := range s.functions {
		s.functions[name] = joinHookFunctionChoices(definitions, other.functions[name])
	}

	for name := range other.functions {
		if _, ok := s.functions[name]; !ok {
			if s.functions == nil {
				s.functions = make(map[string][]hookSourceFunction)
			}

			// A branch may leave the name unbound. It could then invoke
			// an external command, so its dispatch is still unresolved.
			s.functions[name] = nil
		}
	}
}

func (s hookSourceState) hasFunction(name string) bool {
	_, defined := s.functions[name]

	return defined
}

func (s hookSourceState) singleFunction(name string) (hookSourceFunction, bool) {
	if definitions := s.functions[name]; len(definitions) == 1 {
		return definitions[0], true
	}

	return hookSourceFunction{}, false
}

func mergeHookPath(previous *hookSourceState, state hookSourceState) *hookSourceState {
	if previous != nil {
		state = state.join(*previous)
	}

	return &state
}

func hookAndOrLink(next string) bool {
	return next == "&&" || next == "||"
}

func hookAndOrEnd(stmts []*shellsyntax.Statement) int {
	end := 0
	for end+1 < len(stmts) && hookAndOrLink(stmts[end].Next) {
		end++
	}

	return end
}

type hookOutcomes struct {
	success, failure, stopped *hookSourceState
}

func (o hookOutcomes) merged() *hookSourceState {
	merged := o.stopped
	if o.success != nil {
		merged = mergeHookPath(merged, *o.success)
	}

	if o.failure != nil {
		merged = mergeHookPath(merged, *o.failure)
	}

	return merged
}

// The shell evaluates && and || left to right. A bypassed operand retains
// the status and bindings of the last command actually evaluated on that path.
func (w *hookSourceWalk) andOr(e *File, view source.View, stmts []*shellsyntax.Statement, state hookSourceState, chain []report.SourceRef, entrypoint bool) hookOutcomes {
	out := hookOutcomes{success: &state}
	link := "&&"

	for i, stmt := range stmts {
		if i > 0 && !hookAndOrLink(link) {
			break
		}

		active := &out.success
		if link == "||" {
			active = &out.failure
		}

		link = stmt.Next

		if *active == nil {
			continue
		}

		current := **active
		*active = nil

		if !w.trace.work.Spend(1) {
			out.stopped = mergeHookPath(out.stopped, current.blockTrace())
			break
		}

		// A guard may skip registration entirely. Only a reached operand
		// can install a trap, and a later statement can still reset it.
		w.observeTrapText(e, view, stmts[i:], current)
		w.routeOperand(e, view, stmt, current, chain, entrypoint, &out)
	}

	return out
}

func (w *hookSourceWalk) routeOperand(e *File, view source.View, stmt *shellsyntax.Statement, state hookSourceState, chain []report.SourceRef, entrypoint bool, out *hookOutcomes) {
	if stmt.Negated {
		operand := *stmt
		operand.Negated = false

		var inverted hookOutcomes

		w.routeOperand(e, view, &operand, state, chain, entrypoint, &inverted)

		if inverted.success != nil {
			out.failure = mergeHookPath(out.failure, *inverted.success)
		}

		if inverted.failure != nil {
			out.success = mergeHookPath(out.success, *inverted.failure)
		}

		if inverted.stopped != nil {
			out.stopped = mergeHookPath(out.stopped, *inverted.stopped)
		}

		return
	}

	next := state.clone()
	if next.traceBlocked {
		out.stopped = mergeHookPath(out.stopped, next)
		return
	}

	if name := hookBooleanOperand(stmt, state); name != "" {
		// After a join the flag can be either builtin. Each outgoing
		// branch recovers the exact binding selected by its exit status.
		if state.vars[name] != builtinFalse {
			success := next.clone()
			success.bindValue(name, builtinTrue, true)
			success.markVariable(name, hookVariableFact{kind: hookBooleanCommand})
			out.success = mergeHookPath(out.success, success)
		}

		if state.vars[name] != builtinTrue {
			next.bindValue(name, builtinFalse, true)
			next.markVariable(name, hookVariableFact{kind: hookBooleanCommand})
			out.failure = mergeHookPath(out.failure, next)
		}

		return
	}

	if truth, supported, known := w.unaryTest(stmt, state); supported {
		if !known || truth {
			success := next.clone()
			w.refineEmptyTest(stmt.Commands[0], &success, true)
			out.success = mergeHookPath(out.success, success)
		}

		if !known || !truth {
			w.refineEmptyTest(stmt.Commands[0], &next, false)
			out.failure = mergeHookPath(out.failure, next)
		}

		return
	}

	if equal, known := w.stringComparison(stmt, state); known {
		if equal {
			out.success = mergeHookPath(out.success, next)
		} else {
			out.failure = mergeHookPath(out.failure, next)
		}

		return
	}

	if hookDirectoryChange(stmt, state) && !hookCommandWritesDuringExpansion(stmt.Commands[0]) {
		next.changeDirectory(w.directory(stmt.Commands[0].Words[1:], state))
		out.success = mergeHookPath(out.success, next)
		out.failure = mergeHookPath(out.failure, state)

		return
	}

	if !w.statement(e, view, stmt, chain, entrypoint, &next) {
		out.stopped = mergeHookPath(out.stopped, next)
		return
	}

	if !hookKnownStatus(stmt, state, builtinFalse) {
		success := next.clone()
		w.refineDecimalGuard(stmt, &success, true)
		out.success = mergeHookPath(out.success, success)
	}

	switch {
	case hookKnownStatus(stmt, state, builtinTrue), hookKnownStatus(stmt, state, builtinNoop):
	default:
		w.refineDecimalGuard(stmt, &next, false)
		out.failure = mergeHookPath(out.failure, next)
	}
}

func hookBooleanOperand(stmt *shellsyntax.Statement, state hookSourceState) string {
	if state.lookupUnknown || state.hasFunction(builtinTrue) || state.hasFunction(builtinFalse) ||
		len(stmt.Commands) != 1 || stmt.Background || stmt.Next == shellsyntax.Background {
		return ""
	}

	cmd := stmt.Commands[0]
	if len(cmd.Words) != 1 || len(cmd.Assignments)+len(cmd.Redirects) != 0 || len(cmd.Words[0].Parts) != 1 {
		return ""
	}

	name := cmd.Words[0].Parts[0].Text
	if state.kinds[name].kind != hookBooleanCommand || !quotedGlobVariable(cmd.Words[0], name) {
		return ""
	}

	return name
}

func (w *hookSourceWalk) unaryTest(stmt *shellsyntax.Statement, state hookSourceState) (truth, supported, known bool) {
	if len(stmt.Commands) != 1 || stmt.Background || stmt.Next == shellsyntax.Background {
		return false, false, false
	}

	expr, ok := hookBracketExpression(stmt.Commands[0], state)
	if !ok || len(expr) != 2 || !hookTestOperand(expr[1]) {
		return false, false, false
	}

	operator, _ := expr[0].Literal()
	if operator != "-n" && operator != "-z" {
		return false, false, false
	}

	// Redirect failure can change the exit status even for a known operand.
	if len(stmt.Commands[0].Redirects) != 0 {
		return false, false, false
	}

	value, known := w.value(expr[1], state, false)
	truth = (value != "") == (operator == "-n")

	return truth != stmt.Negated, true, known
}

func (w *hookSourceWalk) stringComparison(stmt *shellsyntax.Statement, state hookSourceState) (truth, known bool) {
	if !state.explicitBash || len(stmt.Commands) != 1 || stmt.Background || stmt.Next == shellsyntax.Background || len(stmt.Commands[0].Redirects) != 0 {
		return false, false
	}

	expr, ok := hookBracketExpression(stmt.Commands[0], state)
	if !ok || len(expr) != 3 || !hookTestOperand(expr[0]) || !hookTestOperand(expr[2]) {
		return false, false
	}

	op, _ := expr[1].Literal()
	if op != "=" && op != "!=" {
		return false, false
	}

	left, leftKnown := w.value(expr[0], state, false)
	right, rightKnown := w.value(expr[2], state, false)

	return (left == right) == (op == "="), leftKnown && rightKnown &&
		strings.IndexByte(left, 0) < 0 && strings.IndexByte(right, 0) < 0
}

func hookBracketExpression(cmd *shellsyntax.Command, state hookSourceState) ([]*shellsyntax.Word, bool) {
	if state.lookupUnknown || len(cmd.Words) < 2 || len(cmd.Assignments) != 0 || state.hasFunction(builtinBracketTest) ||
		slices.ContainsFunc(cmd.Redirects, func(r *shellsyntax.Redirect) bool { return !hookDiscardedOutput(r) }) {
		return nil, false
	}

	// The declaration projection marks an unquoted '[' as a potential glob.
	head, tail := cmd.Words[0], cmd.Words[len(cmd.Words)-1]
	end, _ := tail.Literal()

	if len(head.Parts) != 1 || head.Parts[0].Kind != shellsyntax.PartLiteral || head.Parts[0].Text != builtinBracketTest || end != "]" {
		return nil, false
	}

	return cmd.Words[1 : len(cmd.Words)-1], true
}

func hookReadOnlyBracket(cmd *shellsyntax.Command, state hookSourceState) bool {
	expr, ok := hookBracketExpression(cmd, state)
	if !ok {
		return false
	}

	if len(expr) > 1 {
		if leading, _ := expr[0].Literal(); leading == "!" {
			expr = expr[1:]
		}
	}

	switch len(expr) {
	case 0:
		return true
	case 1:
		return hookSingleBracketWord(expr[0])
	case 2:
		op, _ := expr[0].Literal()

		switch op {
		case "-n", "-z", "-e", "-a", "-f", "-d", "-r", "-w", "-x", "-L", "-h", "-s", "-p", "-S",
			"-b", "-c", "-g", "-G", "-k", "-N", "-O", "-t", "-u":
			return hookSingleBracketWord(expr[1])
		}

	case 3:
		op, _ := expr[1].Literal()

		switch op {
		case "-eq", "-ne", "-lt", "-le", "-gt", "-ge":
			// Splitting numeric data cannot introduce a test operator.
			// This establishes no truth value for the comparison.
			if hookNumericExpansion(expr[0], state) && hookLiteralDecimal(expr[2]) ||
				hookLiteralDecimal(expr[0]) && hookNumericExpansion(expr[2], state) ||
				hookNumericExpansion(expr[0], state) && hookNumericExpansion(expr[2], state) {
				return true
			}

			return hookSingleBracketWord(expr[0]) && hookSingleBracketWord(expr[2])
		case "=", "==", "!=", "-nt", "-ot", "-ef":
			return hookSingleBracketWord(expr[0]) && hookSingleBracketWord(expr[2])
		}
	}

	return false
}

func hookNumericExpansion(word *shellsyntax.Word, state hookSourceState) bool {
	if hookLengthExpansion(word) {
		return true
	}

	if word.Writes || word.Expands || len(word.Parts) != 1 {
		return false
	}

	part := word.Parts[0]

	if part.Kind != shellsyntax.PartParameter || !part.PlainParameter {
		return false
	}

	return part.Text == "?" || part.Text == "#" || state.explicitBash && state.kinds[part.Text].kind == hookDecimalScalar
}

func hookLiteralDecimal(word *shellsyntax.Word) bool {
	value, known := word.Literal()
	return known && decimalDigits(value)
}

func hookSingleBracketWord(word *shellsyntax.Word) bool {
	if word.Writes {
		return false
	}

	// One argument is a string test. Do not use that rule for expansions
	// that can introduce more than one field.
	_, literal := word.Literal()

	return literal || hookFixedArgument(word) || hookQuotedScalarOperand(word)
}

func hookQuotedScalarOperand(word *shellsyntax.Word) bool {
	if word.Writes || len(word.Parts) == 0 {
		return false
	}

	for _, part := range word.Parts {
		if part.Kind == shellsyntax.PartLiteral {
			if !part.Quoted && strings.ContainsAny(part.Text, "*?[~{}") {
				return false
			}

			continue
		}

		if !part.Quoted {
			return false
		}

		switch part.Kind {
		case shellsyntax.PartParameter, shellsyntax.PartParameterDefaultEmpty, shellsyntax.PartParameterDefaultDot, shellsyntax.PartParameterScriptDir, shellsyntax.PartParameterBashSource, shellsyntax.PartParameterLength, shellsyntax.PartSubstitution:
			if part.Text == "@" || part.Text == "*" || part.Kind == shellsyntax.PartParameter && word.Expands {
				return false
			}
		case shellsyntax.PartParameterValue:
			if !part.SingleField {
				return false
			}
		default:
			return false
		}
	}

	return true
}

func hookGitProbe(cmd *shellsyntax.Command, state hookSourceState) bool {
	if state.lookupUnknown || state.hasFunction("git") || len(cmd.Assignments) != 0 ||
		(len(cmd.Words) != 3 && len(cmd.Words) != 5 && len(cmd.Words) != 8) {
		return false
	}

	verb, _ := cmd.Words[0].Literal()
	if verb != "git" || slices.ContainsFunc(cmd.Redirects, func(redirect *shellsyntax.Redirect) bool { return !hookDiscardedOutput(redirect) }) {
		return false
	}

	first, _ := cmd.Words[1].Literal()
	second, _ := cmd.Words[2].Literal()

	if len(cmd.Words) == 3 {
		return first == "rev-parse" && second == "--git-dir"
	}

	third, _ := cmd.Words[3].Literal()

	if len(cmd.Words) == 8 {
		status, _ := cmd.Words[4].Literal()
		heads, _ := cmd.Words[5].Literal()

		// Only the status is observed. No assumption about the remote
		// or its response is needed to preserve caller shell bindings.
		return len(cmd.Redirects) == 2 && cmd.Redirects[0].Op == shellsyntax.RedirectOutput &&
			(cmd.Redirects[0].FD == "" || cmd.Redirects[0].FD == shellsyntax.StdoutFD) &&
			cmd.Redirects[1].FD == shellsyntax.StderrFD &&
			first == "-C" && hookTestOperand(cmd.Words[2]) && third == "ls-remote" &&
			status == "--exit-code" && heads == "--heads" && hookTestOperand(cmd.Words[6]) && hookTestOperand(cmd.Words[7])
	}

	switch first {
	case "-C":
		last, _ := cmd.Words[4].Literal()
		return hookTestOperand(cmd.Words[2]) && third == "rev-parse" && last == "--git-dir"
	case "rev-parse":
		return second == "--verify" && third == "--quiet" && hookTestOperand(cmd.Words[4])
	default:
		return false
	}
}

func hookReadOnlyPipeline(stmt *shellsyntax.Statement, state hookSourceState) bool {
	if state.lookupUnknown || len(stmt.Commands) < 2 || len(stmt.Pipes) != len(stmt.Commands)-1 {
		return false
	}

	// The final stage may execute in the caller under lastpipe. Only
	// classify commands that cannot change its shell bindings.
	for _, cmd := range stmt.Commands {
		if !hookPipelineStage(cmd, state) {
			return false
		}
	}

	return true
}

func hookPipelineStage(cmd *shellsyntax.Command, state hookSourceState) bool {
	if len(cmd.Words) == 0 || len(cmd.Assignments) != 0 || hookCommandWritesDuringExpansion(cmd) {
		return false
	}

	name, known := cmd.Words[0].Literal()
	if !known || state.hasFunction(name) {
		return false
	}

	switch name {
	case "cat", "cut", builtinEcho, "grep", "head", "ls", "tail", "tr", "wc":
	case "cmp":
		if len(cmd.Words) != 4 {
			return false
		}

		option, _ := cmd.Words[1].Literal()
		if option != "-s" || !hookTestOperand(cmd.Words[2]) || !hookTestOperand(cmd.Words[3]) {
			return false
		}
	case "jq":
		if !hookJQReadOnlyPredicate(cmd.Words[1:], state) && !hookJQDataObject(cmd.Words[1:]) {
			return false
		}
	case "git":
		return hookGitProbe(cmd, state) || hookGitNameOnlyDiff(cmd)
	case builtinPrintf:
		if len(cmd.Words) < 2 {
			return false
		}

		format, constant := cmd.Words[1].Literal()
		if !constant || !hookReadOnlyPrintf(format) {
			return false
		}
	default:
		return false
	}

	for _, redirect := range cmd.Redirects {
		if !hookDiscardedOutput(redirect) {
			return false
		}
	}

	return true
}

func hookGitNameOnlyDiff(cmd *shellsyntax.Command) bool {
	words := cmd.Words[1:]
	if len(words) == 4 {
		option, _ := words[0].Literal()
		if option != "-C" || !hookTestOperand(words[1]) {
			return false
		}

		words = words[2:]
	}

	if len(words) != 2 || !hookDecimalRedirects(cmd, false) {
		return false
	}

	verb, _ := words[0].Literal()
	format, _ := words[1].Literal()

	return verb == "diff" && format == "--name-only"
}

var hookJQHasKeys = regexp.MustCompile(`^has\("[A-Za-z_][A-Za-z_0-9]*"\)(?: and has\("[A-Za-z_][A-Za-z_0-9]*"\))*$`)

func hookJQReadOnlyPredicate(words []*shellsyntax.Word, state hookSourceState) bool {
	if len(words) < 2 || len(words) > 3 {
		return false
	}

	option, _ := words[0].Literal()
	filter, _ := words[1].Literal()

	return option == "-e" && (filter == "." || hookJQHasKeys.MatchString(filter)) &&
		(len(words) == 2 || hookKnownFileOperand(words[2], state))
}

// jq -n --arg binds a single data value. Accept only object construction
// from that value and constant strings, without evaluating the filter.
func hookJQDataObject(words []*shellsyntax.Word) bool {
	if len(words) != 5 || !hookTestOperand(words[3]) {
		return false
	}

	mode, _ := words[0].Literal()
	option, _ := words[1].Literal()
	key, _ := words[2].Literal()
	filter, known := words[4].Literal()

	if mode != "-n" || option != "--arg" || !hookVariableName(key) || !known || len(filter) > maxHookSourceValue {
		return false
	}

	rest, ok := hookJQObjectFields(strings.TrimSpace(filter), "$"+key, 0)

	return ok && rest == ""
}

const maxJQObjectDepth = 8

var (
	jqFieldName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z_0-9]*\s*:\s*`)
	jqTextValue = regexp.MustCompile(`^"[^"\\[:cntrl:]]*"`)
)

func hookJQObjectFields(text, arg string, depth int) (string, bool) {
	if depth >= maxJQObjectDepth || !strings.HasPrefix(text, "{") {
		return "", false
	}

	for {
		text = strings.TrimLeft(text[1:], " \t\n\r")
		key := jqFieldName.FindString(text)

		if key == "" {
			return "", false
		}

		text = text[len(key):]
		switch {
		case strings.HasPrefix(text, "{"):
			rest, ok := hookJQObjectFields(text, arg, depth+1)
			if !ok {
				return "", false
			}

			text = rest
		case strings.HasPrefix(text, arg):
			text = text[len(arg):]
		default:
			value := jqTextValue.FindString(text)
			if value == "" {
				return "", false
			}

			text = text[len(value):]
		}

		text = strings.TrimLeft(text, " \t\n\r")
		if !strings.HasPrefix(text, ",") {
			return strings.CutPrefix(text, "}")
		}
	}
}

func hookPrintfMayWrite(args []*shellsyntax.Word) bool {
	if len(args) == 0 {
		return false
	}

	format, known := args[0].Literal()
	if format == "--" {
		if len(args) == 1 {
			return false
		}

		format, known = args[1].Literal()
	}

	return !known || !hookReadOnlyPrintf(format)
}

// Bash printf can write a variable through its -v option or a %n
// conversion. Allow only formats whose conversions are known to emit data.
func hookReadOnlyPrintf(format string) bool {
	if strings.HasPrefix(format, "-") {
		return false
	}

	for {
		_, suffix, hasConversion := strings.Cut(format, "%")
		if !hasConversion {
			return true
		}

		conversion := strings.TrimLeft(suffix, "0123456789")
		if conversion == "" || !strings.ContainsRune("%sbqdiouxX", rune(conversion[0])) {
			return false
		}

		format = conversion[1:]
	}
}

func hookTestOperand(word *shellsyntax.Word) bool {
	if word.Expands || word.Writes {
		return false
	}

	for _, part := range word.Parts {
		switch part.Kind {
		case shellsyntax.PartLiteral:
		case shellsyntax.PartParameter, shellsyntax.PartParameterDefaultDot, shellsyntax.PartParameterDefaultEmpty, shellsyntax.PartParameterScriptDir:
			if !part.Quoted || part.Text == "@" || part.Text == "*" {
				return false
			}
		default:
			return false
		}
	}

	return true
}

func simpleHookCommand(stmt *shellsyntax.Statement, name string) bool {
	if stmt.Negated || len(stmt.Commands) != 1 {
		return false
	}

	cmd := stmt.Commands[0]
	if len(cmd.Words) == 0 || len(cmd.Assignments) != 0 || len(cmd.Redirects) != 0 {
		return false
	}

	head, _ := cmd.Words[0].Literal()

	return head == name && (name == "cd" || len(cmd.Words) == 1)
}

func hookKnownStatus(stmt *shellsyntax.Statement, state hookSourceState, name string) bool {
	return !state.lookupUnknown && !state.hasFunction(name) && !stmt.Background && stmt.Next != shellsyntax.Background && simpleHookCommand(stmt, name)
}

func (w *hookSourceWalk) conditional(e *File, view source.View, cmd *shellsyntax.Command, state hookSourceState, chain []report.SourceRef, entrypoint bool) hookSourceState {
	if len(cmd.Alternatives) != 2 || cmd.Prelude == nil || len(cmd.Prelude.Statements) == 0 {
		return state.opaque()
	}

	predicate := cmd.Prelude.Statements

	last := len(predicate) - 1
	for last > 0 && hookAndOrLink(predicate[last-1].Next) {
		last--
	}

	state = w.commands(e, view, &shellsyntax.File{Statements: predicate[:last]}, state, chain, entrypoint)
	if state.returned || state.exited || state.traceBlocked {
		return state
	}

	out := w.andOr(e, view, predicate[last:], state, chain, entrypoint)

	merged := out.stopped
	for i, branch := range []*hookSourceState{out.success, out.failure} {
		if branch != nil {
			next := w.commands(e, view, cmd.Alternatives[i], *branch, chain, entrypoint)
			merged = mergeHookPath(merged, next)
		}
	}

	return *merged
}

func (s *hookSourceState) changeDirectory(cwd string) {
	s.cwd = cwd
	s.bindValue("PWD", "", false)
	s.bindValue("OLDPWD", "", false)
}
