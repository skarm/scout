package hooktrace

import (
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/analysis/analysisbudget"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/artifactpath"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

const (
	maxHookVariableValues = 128
)

const (
	maxHookSourceDepth   = 6
	maxHookSourceValue   = 4096
	maxLiteralPrintBytes = 512
	maxHookArguments     = 32
	pluginRootValue      = "\x00scout-plugin-root"
	pluginRootMarker     = pluginRootValue + "/"
	bashExecutable       = "\x00scout-bash"
)

const (
	envPath           = "PATH"
	envCDPath         = "CDPATH"
	envIFS            = "IFS"
	envShellOpts      = "SHELLOPTS"
	envShellStartup   = "ENV"
	envGlobIgnore     = "GLOBIGNORE"
	envFuncNest       = "FUNCNEST"
	envPosixlyCorrect = "POSIXLY_CORRECT"
	envOptInd         = "OPTIND"
)

const (
	envBashStartup     = "BASH_ENV"
	envBashShebang     = "/usr/bin/env bash"
	builtinNoop        = ":"
	builtinTrue        = "true"
	builtinFalse       = "false"
	builtinEcho        = "echo"
	builtinPrintf      = "printf"
	builtinTest        = "test"
	builtinBracketTest = "["
	builtinEval        = "eval"
	builtinTrap        = "trap"
)

const (
	builtinAlias    = "alias"
	builtinHash     = "hash"
	builtinExec     = "exec"
	builtinCommand  = "command"
	builtinInvoker  = "builtin"
	builtinEnable   = "enable"
	builtinShopt    = "shopt"
	builtinSet      = "set"
	builtinUnset    = "unset"
	builtinDeclare  = "declare"
	builtinLocal    = "local"
	builtinTypeset  = "typeset"
	builtinReadonly = "readonly"
)

type hookSourceWalk struct {
	trace             *Tracer
	scope             Scope
	config            *File
	active            map[string]bool
	activeFunctions   map[hookFunctionKey]bool
	origins           map[string]*document.File
	rootLaunch        *shellsyntax.Command
	event             string
	boundedArrayDepth int
	bashFallback      bool
	numericCaseDepth  int
	tracingLoop       bool
}

func (w *hookSourceWalk) argv(e *File, command, args *jsonconfig.Node, initial report.SourceRef) bool {
	if args.Kind != jsonconfig.KindArray {
		return false
	}

	for _, arg := range args.Elements {
		value, text := arg.Text()
		if !text || strings.IndexByte(value, 0) >= 0 {
			return false
		}
	}

	name, _ := command.Text()
	direct := !IsShellInterpreter(name)
	operand, span := name, command.Span
	firstArgument := 0

	if !direct {
		index := shellsyntax.FileArgumentIndex(len(args.Elements), func(i int) (string, bool) { return args.Elements[i].Text() })
		if index < 0 {
			return false
		}

		arg := args.Elements[index]

		operand, _ = arg.Text()
		span = arg.Span
		firstArgument = index + 1
	}

	suffix, rooted := literalRootSuffix(operand, w.scope.Host, true)
	if !rooted {
		return false
	}

	span.Start = min(span.Start, initial.ByteStart)

	span.End = max(span.End, initial.ByteEnd)
	if at := e.SourceRef(span); at != nil {
		initial = *at
	}

	value := pluginRootMarker + suffix
	rel, reason := w.resolveFile(value, "")

	if reason != "" {
		w.gap(initial, reason, "A shell source path could not be resolved within the captured plugin.")
		return false
	}

	steps := []report.SourceRef{initial}
	state := hookSourceState{
		scriptPath: value, sourcePath: value, explicitBash: w.knownLaunchBash(rel, steps, name, direct),
		positional: w.fileArgv(args.Elements[firstArgument:]),
	}
	w.seedHostEnvironment(&state)
	w.seedHookLocale(&state)
	_, checked := w.follow(rel, state, steps, direct)

	return checked
}

func (w *hookSourceWalk) fileArgv(words []*jsonconfig.Node) hookSourceArguments {
	args := make([]hookSourceArgument, 0, min(len(words), maxHookArguments))
	for _, word := range words {
		if len(args) == maxHookArguments {
			return hookSourceArguments{values: args}
		}

		value, _ := word.Text()
		if strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}") && rootParameter(w.scope.Host, value[2:len(value)-1], true) {
			args = append(args, hookSourceArgument{value: pluginRootValue, known: true})
		} else {
			args = append(args, hookSourceArgument{value: value, known: !strings.ContainsRune(value, '$')})
		}
	}

	return hookSourceArguments{values: args, exact: true}
}

type hookSourceState struct {
	work            *analysisbudget.Sequence
	bindingVersion  *hookMapVersion
	vars            map[string]string
	kinds           map[string]hookVariableFact
	locals          map[string]hookSourceLocal
	readonly        map[string]bool // some reachable path locked this variable
	returns         *hookSourceState
	functionVersion *hookMapVersion
	functions       map[string][]hookSourceFunction // present with no candidates means the definition is unknown
	cwd             string
	positional      hookSourceArguments
	scriptPath      string
	sourcePath      string
	explicitBash    bool
	canReturn       bool
	lookupUnknown   bool
	rootUnknown     bool
	noglob          bool
	hookOutput      bool
	trapCommands    hookTrapCommands
	trapFunctions   map[string]bool
	returned        bool
	exited          bool
	traceBlocked    bool
}

func (w *hookSourceWalk) commands(e *File, view source.View, tree *shellsyntax.File, state hookSourceState, chain []report.SourceRef, entrypoint bool) hookSourceState {
	state.work = w.trace.work
	if tree == nil || state.traceBlocked {
		return state
	}

	for i := 0; i < len(tree.Statements); {
		stmts := tree.Statements[i:]

		if !w.trace.work.Spend(1) {
			return state.blockTrace()
		}

		end := hookAndOrEnd(stmts)
		if end == 0 {
			w.observeTrapText(e, view, stmts, state)

			if next, split := w.numericCaseContinuation(e, view, stmts, state, chain, entrypoint); split {
				return next
			}
		}

		if end != 0 && stmts[end].Next == shellsyntax.Background {
			w.traceBackgroundList(e, view, stmts[:end+1], state, chain, entrypoint)
		} else if end != 0 {
			out := w.andOr(e, view, stmts, state, chain, entrypoint)

			state = *out.merged()
			if out.success == nil && out.failure == nil {
				return state
			}
		} else if !w.statement(e, view, stmts[0], chain, entrypoint, &state) {
			return state
		}

		i += end + 1
	}

	return state
}

func (s hookSourceState) opaque() hookSourceState {
	s.cwd, s.vars, s.positional, s.scriptPath = "", nil, hookSourceArguments{}, ""
	s.sourcePath = ""
	s.kinds, s.bindingVersion = nil, nil
	s.locals = nil
	s.readonly = nil
	s.explicitBash = false
	s.noglob = false
	s.functions, s.functionVersion = nil, nil
	s.rootUnknown, s.lookupUnknown = true, true

	return s
}

func (s hookSourceState) blockTrace() hookSourceState {
	s = s.opaque()
	s.traceBlocked = true

	return s
}

func (w *hookSourceWalk) value(word *shellsyntax.Word, state hookSourceState, assignment bool) (string, bool) {
	if value, known := w.knownPluginRootPath(word, state); known {
		return value, true
	}

	if value, known := hookTrimmedPrefix(word, state, assignment); known {
		return value, true
	}

	if word == nil || word.Expands {
		return "", false
	}

	var b strings.Builder

	for _, part := range word.Parts {
		switch part.Kind {
		case shellsyntax.PartLiteral:
			b.WriteString(part.Text)
		case shellsyntax.PartParameterReplaceAll:
			value, ok := w.replaceAll(part, state)
			if !ok {
				return "", false
			}

			b.WriteString(value)
		case shellsyntax.PartSubstitution:
			value, ok := w.hookPathSubstitution(part, state, assignment)
			if !ok {
				return "", false
			}

			b.WriteString(value)
		case shellsyntax.PartParameter, shellsyntax.PartParameterDefaultDot, shellsyntax.PartParameterDefaultEmpty, shellsyntax.PartParameterScriptDir, shellsyntax.PartParameterBashSource, shellsyntax.PartParameterBashSourceDir:
			if (!assignment && !part.Quoted) || part.Text == "@" || part.Text == "*" {
				return "", false
			}

			if rootParameter(w.scope.Host, part.Text, true) && !state.rootUnknown {
				b.WriteString(pluginRootValue)
				continue
			}

			value, ok := state.expandParameter(part)
			if !ok {
				return "", false
			}

			b.WriteString(value)
		default:
			return "", false
		}

		if b.Len() > maxHookSourceValue {
			return "", false
		}
	}

	return b.String(), true
}

func (w *hookSourceWalk) bind(cmd *shellsyntax.Command, state *hookSourceState) {
	for _, assignment := range cmd.Assignments {
		if rootParameter(w.scope.Host, assignment.Name, true) {
			state.rootUnknown = true
			state.bindValue(assignment.Name, "", false)

			continue
		}

		value, known := w.value(assignment.Value, *state, true)
		if hookAssignmentAffectsLookup(assignment.Name) && !hookSystemPathAssignment(assignment.Name, value, known) &&
			!(assignment.Name == envIFS && hookLiteralAssignmentWord(assignment.Value)) {
			*state = state.opaque()
			continue
		}

		kind := w.assignmentKind(assignment.Value, *state)
		if state.explicitBash && state.kinds[assignment.Name].indexedArray() && assignment.Value != nil && assignment.Value.ArrayAppend {
			state.forgetAppendedArray(assignment.Name)
			continue
		}

		state.bindValue(assignment.Name, value, known)

		if kind != 0 && hookLocalVariable(assignment.Name, pluginRootParameters[w.scope.Host]) {
			state.markAssignmentKind(assignment, kind)
		}
	}
}

func hookSystemPathAssignment(name, value string, known bool) bool {
	if name != envPath || !known || value == "" {
		return false
	}

	for dir := range strings.SplitSeq(value, ":") {
		if dir != "/bin" && dir != "/usr/bin" {
			return false
		}
	}

	return true
}

func hookAssignmentAffectsLookup(name string) bool {
	switch name {
	case envPath, envCDPath, envIFS, envBashStartup, envShellStartup:
		return true
	default:
		return strings.HasPrefix(name, "LD_") || strings.HasPrefix(name, "DYLD_")
	}
}

func (s *hookSourceState) bindValue(name, value string, known bool) {
	previous, exists := s.vars[name]

	known = known && !s.readonly[name] && (exists || len(s.vars) < maxHookVariableValues)
	if exists == known && (!known || previous == value) && s.kinds[name].kind == 0 {
		return
	}

	if !s.prepareBindingWrite() {
		return
	}

	delete(s.kinds, name)

	if !known {
		delete(s.vars, name)
		return
	}

	if s.vars == nil {
		s.vars = make(map[string]string)
	}

	s.vars[name] = value
}

func (w *hookSourceWalk) statement(e *File, view source.View, stmt *shellsyntax.Statement, chain []report.SourceRef, entrypoint bool, state *hookSourceState) bool {
	if stmt.Negated {
		// An and/or list handles the inverted status separately. A
		// standalone negation still executes its operand and its effects.
		operand := *stmt
		operand.Negated = false
		stmt = &operand
	}

	if len(stmt.Commands) == 1 && hookReadOnlyBracket(stmt.Commands[0], *state) {
		w.traceSubstitutions(e, view, stmt.Commands[0], *state, chain)
		return true
	}

	if w.hookReadOnlyPredicate(stmt, state) {
		w.traceSubstitutions(e, view, stmt.Commands[0], *state, chain)
		return true
	}

	if hookReadOnlyPipeline(stmt, *state) {
		for _, cmd := range stmt.Commands {
			w.traceSubstitutions(e, view, cmd, *state, chain)
		}

		return true
	}

	if w.traceExplicitSubshell(e, view, stmt, *state, chain) {
		return true
	}

	if w.traceForkedStatement(e, view, stmt, state, chain, entrypoint) {
		return true
	}

	if len(stmt.Commands) != 1 {
		w.skipStatement(e, view, stmt, entrypoint, state)

		return true
	}

	return w.command(e, view, stmt, chain, entrypoint, state)
}

func (w *hookSourceWalk) traceExplicitSubshell(e *File, view source.View, stmt *shellsyntax.Statement, state hookSourceState, chain []report.SourceRef) bool {
	if len(stmt.Commands) != 1 {
		return false
	}

	cmd := stmt.Commands[0]
	if cmd.Subshell == nil || len(cmd.Words) != 0 || len(cmd.Assignments) != 0 ||
		hookCommandWritesDuringExpansion(cmd) {
		return false
	}

	lock := hookAppendLockSubshell(cmd, state)
	if !lock {
		for _, redirect := range cmd.Redirects {
			if !hookDiscardedOutput(redirect) && !hookNullInput(redirect) &&
				!(stmt.Background && hookGroupFileOutput(redirect) && !hookWordHasSubstitution(redirect.Target) && hookEnvironmentOutput(cmd.Redirects) == nil) {
				return false
			}
		}
	}

	w.traceSubstitutions(e, view, cmd, state, chain)
	child := state.child()
	child.hookOutput = state.hookOutput && (lock || hookKeepsOutput(cmd.Redirects))
	w.commands(e, view, cmd.Subshell, child, chain, true)

	return true
}

func (w *hookSourceWalk) command(e *File, view source.View, stmt *shellsyntax.Statement, chain []report.SourceRef, entrypoint bool, state *hookSourceState) bool {
	cmd := stmt.Commands[0]
	if len(cmd.NumericTest) != 0 {
		return w.unverifiedCommand(e, view, cmd, state, "Shell arithmetic operands could not be verified.")
	}

	if len(cmd.IndirectTest) != 0 {
		return w.unverifiedCommand(e, view, cmd, state, "An indirect shell test operand has no verified scalar referent.")
	}

	if len(cmd.IndexedTest) != 0 {
		return w.unverifiedCommand(e, view, cmd, state, "An indexed shell test operand has no verified subscript.")
	}

	if cmd.ArithmeticUpdate != "" {
		return w.updateArithmeticBinding(e, view, cmd, state)
	}

	if w.applyLoop(e, view, cmd, state, chain) {
		return !state.exited && !state.returned && !state.traceBlocked
	}

	if hookPlainCompound(cmd) && cmd.Case != nil {
		*state = w.caseStatement(e, view, cmd, *state, chain, entrypoint)
		return !state.returned && !state.exited && !state.traceBlocked
	}

	if (cmd.Group != nil || cmd.ExclusiveBranches) && hookPlainCompound(cmd) {
		if cmd.Group != nil {
			*state = w.commands(e, view, cmd.Group, *state, chain, entrypoint)
		} else {
			*state = w.conditional(e, view, cmd, *state, chain, entrypoint)
		}

		return !state.returned && !state.exited && !state.traceBlocked
	}

	if cmd.FunctionName != "" && cmd.FunctionBody != nil && len(cmd.Redirects) == 0 {
		return w.bindFunction(e, view, cmd, chain, state)
	}

	if w.bindDefaultAssignment(cmd, state) {
		return true
	}

	if w.hasUnverifiedExpansion(cmd, *state) {
		return w.unverifiedCommand(e, view, cmd, state, "Shell expansions can change bindings used by further source commands.")
	}

	w.traceSubstitutions(e, view, cmd, *state, chain)

	return w.applySimpleCommand(e, view, cmd, chain, entrypoint, state)
}

func (w *hookSourceWalk) applySimpleCommand(e *File, view source.View, cmd *shellsyntax.Command, chain []report.SourceRef, entrypoint bool, state *hookSourceState) bool {
	if choices := hookUtilityCall(cmd, *state); choices != nil {
		return w.followUtilityChoices(e, view, cmd, choices, chain, entrypoint, state)
	}

	if hookDiscardStreams(cmd, *state) {
		state.hookOutput = state.hookOutput && hookKeepsOutput(cmd.Redirects)
		return true
	}

	if w.traceHostEnvironmentWrite(e, view, cmd, *state) {
		return true
	}

	if w.traceLocalProgram(e, view, cmd, state, chain) {
		return true
	}

	if replaces, traced := w.traceRuntimeLaunch(e, view, cmd, *state, chain); traced {
		state.exited = replaces
		return !replaces
	}

	if replaces, traced := w.traceRuntimeInline(e, view, cmd, *state, chain); traced {
		state.exited = replaces
		return !replaces
	}

	if w.traceRuntimeInput(e, view, cmd, *state, chain) {
		return true
	}

	if w.traceTerminalNotifier(e, view, cmd, *state) {
		return true
	}

	if w.traceHostUpdatedInput(e, view, cmd, *state) {
		return true
	}

	if w.bindDefaultDirectory(e, view, cmd, state) || w.bindAssignment(cmd, state) {
		return true
	}

	if hookDisownLastJob(cmd, *state) || hookBareExport(cmd, *state) || hookLiteralNoop(cmd, *state) || hookRedirectedIO(cmd, *state) || w.forgetReadDestinations(cmd, state) {
		return true
	}

	if len(cmd.Words) == 0 || len(cmd.Redirects) != 0 || len(cmd.Assignments) != 0 {
		return w.modifiedStatement(e, view, cmd, chain, entrypoint, state)
	}

	return w.simpleStatement(e, view, cmd, chain, entrypoint, state)
}

func (w *hookSourceWalk) bindAssignment(cmd *shellsyntax.Command, state *hookSourceState) bool {
	if len(cmd.Words) != 0 || len(cmd.Assignments) == 0 {
		return false
	}

	ordinary := hookSourceAssignment(cmd, *state)
	if len(cmd.Redirects) == 0 {
		if ordinary {
			w.bind(cmd, state)
			return true
		}

		return w.bindShellDeclaration(cmd, state)
	}

	if state.lookupUnknown || !ordinary || slices.ContainsFunc(cmd.Redirects, func(r *shellsyntax.Redirect) bool {
		return !hookDiscardedOutput(r)
	}) {
		return false
	}

	// A failed redirect can leave the previous assignment intact.
	before := state.clone()
	w.bind(cmd, state)
	*state = state.join(before)

	return true
}

func (w *hookSourceWalk) updateArithmeticBinding(e *File, view source.View, cmd *shellsyntax.Command, state *hookSourceState) bool {
	counter := cmd.ArithmeticUpdate
	if !state.explicitBash || len(cmd.Redirects) != 0 || !w.decimalBinding(counter, *state) {
		return w.unverifiedCommand(e, view, cmd, state, "The shell arithmetic update may evaluate an unverified value.")
	}

	state.bindValue(counter, "", false)
	state.markDecimal(counter)

	return true
}

func (w *hookSourceWalk) bindFunction(e *File, view source.View, cmd *shellsyntax.Command, chain []report.SourceRef, state *hookSourceState) bool {
	if state.trapCommands&hookTrapCommand(cmd.FunctionName) != 0 || state.trapFunctions[cmd.FunctionName] {
		return w.unverifiedCommand(e, view, cmd, state, "A function definition can change a registered shell trap.")
	}

	if !state.prepareFunctionWrite() {
		return false
	}

	w.defineFunction(e, view, cmd, chain, state)

	return true
}

func hookPlainCompound(cmd *shellsyntax.Command) bool {
	return len(cmd.Words) == 0 && len(cmd.Redirects) == 0 && len(cmd.Assignments) == 0 && len(cmd.Invalidates) == 0
}

func hookBareExport(cmd *shellsyntax.Command, state hookSourceState) bool {
	return cmd.Declaration == "export" && len(cmd.DeclarationArgs) == 0 && len(cmd.Assignments) == 0 &&
		len(cmd.Words) == 0 && len(cmd.Redirects) == 0 && len(cmd.Invalidates) == 0 &&
		!state.lookupUnknown && !state.hasFunction("export")
}

func hookRedirectedIO(cmd *shellsyntax.Command, state hookSourceState) bool {
	if state.lookupUnknown || len(cmd.Words) == 0 || len(cmd.Redirects) == 0 || len(cmd.Assignments) != 0 {
		return false
	}

	// A single command with discarded output has the same binding proof
	// as a pipeline stage. A redirected grep predicate preserves bindings.
	if hookPipelineStage(cmd, state) {
		return true
	}

	name, _ := cmd.Words[0].Literal()
	if state.hasFunction(name) {
		return false
	}

	if name == "cat" && len(cmd.Words) == 1 {
		return hookCatHereDocument(cmd.Redirects)
	}

	if name != builtinEcho && (name != builtinPrintf || hookPrintfMayWrite(cmd.Words[1:])) {
		return false
	}

	for _, redirect := range cmd.Redirects {
		switch redirect.Op {
		case shellsyntax.RedirectOutput, shellsyntax.RedirectAppend, shellsyntax.RedirectDuplicateOutput:
		default:
			return false
		}
	}

	return true
}

func hookCatHereDocument(redirects []*shellsyntax.Redirect) bool {
	input := false

	for _, redirect := range redirects {
		if (redirect.Op == shellsyntax.RedirectHereDoc || redirect.Op == shellsyntax.RedirectStripHereDoc) && (redirect.FD == "" || redirect.FD == shellsyntax.StdinFD) && redirect.BodyVerified {
			if input {
				return false
			}

			input = true
		} else if !hookDiscardedOutput(redirect) {
			return false
		}
	}

	return input
}

func (s *hookSourceState) applyWhileAssignments(names []string, root string) bool {
	if len(names) == 0 || s.lookupUnknown {
		return false
	}

	for _, name := range names {
		if !hookOrdinaryVariable(name, root) {
			return false
		}
	}

	for _, name := range names {
		s.bindValue(name, "", false)
	}

	return true
}

func hookOrdinaryVariable(name, root string) bool {
	if root == pluginRootParameters[report.HostCodex] && name == codexHookRootAlias {
		return false
	}

	switch name {
	case root, envPath, envCDPath, envIFS, envShellOpts, envShellStartup, envGlobIgnore, envFuncNest, envPosixlyCorrect, envOptInd:
		return false
	default:
		return !strings.HasPrefix(name, "BASH") && !strings.HasPrefix(name, "LD_") && !strings.HasPrefix(name, "DYLD_")
	}
}

func hookLiteralNoop(cmd *shellsyntax.Command, state hookSourceState) bool {
	if len(cmd.Words) != 1 || len(cmd.Assignments) != 0 || len(cmd.Redirects) != 1 || state.lookupUnknown || state.hasFunction(builtinNoop) {
		return false
	}

	name, _ := cmd.Words[0].Literal()
	redirect := cmd.Redirects[0]

	return name == builtinNoop && redirect.Op == shellsyntax.RedirectHereDoc && (redirect.FD == "" || redirect.FD == shellsyntax.StdinFD) && redirect.QuotedDelimiter && redirect.BodyVerified
}

func (w *hookSourceWalk) hookReadOnlyPredicate(stmt *shellsyntax.Statement, state *hookSourceState) bool {
	if len(stmt.Commands) != 1 {
		return false
	}

	cmd := stmt.Commands[0]
	if w.hookSafeTest(cmd, *state) {
		if cmd.RegexTest && !stmt.Background && stmt.Next != shellsyntax.Background {
			state.bindValue("BASH_REMATCH", "", false)
		}

		return true
	}

	return hookGitProbe(cmd, *state) || hookCommandLookupProbe(cmd, *state) || w.arithmeticBracket(cmd, *state) ||
		w.indexedStringComparison(cmd, *state)
}

func hookCommandLookupProbe(cmd *shellsyntax.Command, state hookSourceState) bool {
	if state.lookupUnknown || state.hasFunction(builtinCommand) {
		return false
	}

	if len(cmd.Words) != 3 || len(cmd.Assignments) != 0 || hookCommandWritesDuringExpansion(cmd) {
		return false
	}

	for _, redirect := range cmd.Redirects {
		if !hookDiscardedOutput(redirect) {
			return false
		}
	}

	name, _ := cmd.Words[0].Literal()
	option, _ := cmd.Words[1].Literal()
	operand := hookTestOperand(cmd.Words[2])

	return name == builtinCommand && (option == "-v" || option == "-V") && operand
}

func hookNullInput(redirect *shellsyntax.Redirect) bool {
	if redirect.Op != shellsyntax.RedirectInput || redirect.FD != "" && redirect.FD != shellsyntax.StdinFD {
		return false
	}

	target, known := redirect.Target.Literal()

	return known && target == "/dev/null"
}

func hookDiscardedOutput(redirect *shellsyntax.Redirect) bool {
	target, known := redirect.Target.Literal()
	if !known {
		return false
	}

	if redirect.Op == shellsyntax.RedirectDuplicateOutput {
		return redirect.FD == shellsyntax.StderrFD && target == "1" || (redirect.FD == "" || redirect.FD == shellsyntax.StdoutFD) && target == "2"
	}

	return target == "/dev/null" && (redirect.Op == shellsyntax.RedirectOutput || redirect.Op == shellsyntax.RedirectBoth) &&
		(redirect.FD == "" || redirect.FD == shellsyntax.StdoutFD || redirect.FD == shellsyntax.StderrFD)
}

func hookSourceAssignment(cmd *shellsyntax.Command, state hookSourceState) bool {
	return cmd.Declaration == "" || cmd.Declaration == "export" && len(cmd.DeclarationArgs) == 0 && !state.hasFunction("export")
}

func (w *hookSourceWalk) simpleStatement(e *File, view source.View, cmd *shellsyntax.Command, chain []report.SourceRef, entrypoint bool, state *hookSourceState) bool {
	cmd = expandLiteralCommandArray(cmd, state)

	name, literal := cmd.Words[0].Literal()
	if continued, handled := w.dispatchKnownCommand(e, view, cmd, chain, state, name, literal); handled {
		return continued
	}

	if name == builtinExec {
		if w.execShell(e, view, cmd, *state, chain) {
			state.exited = true
			return false
		}

		return w.unverifiedExec(e, view, cmd, state)
	}

	if !literal && !w.directLaunch(e, view, cmd, state, chain) {
		return w.unverifiedCommand(e, view, cmd, state, "An expanded shell command name prevents resolving further source commands.")
	}

	if hookLiteralLocalLaunch(name, literal, *state) {
		return w.linkCommand(e, view, cmd, name, state, chain)
	}

	if hookHasSourceCommand(cmd, entrypoint) && w.runtimeSourceOperand(cmd, name, *state) {
		w.commandGap(e, view, cmd.Span, "hook_source_dynamic", "Shell expansions prevent resolving this source command.")

		*state = state.blockTrace()

		return false
	}

	if w.rootChanged(cmd) {
		state.rootUnknown = true
		state.vars = nil
		state.kinds, state.bindingVersion = nil, nil
	}

	switch name {
	case "break", "continue":
		if w.boundedArrayDepth > 0 || w.tracingLoop {
			return w.unverifiedCommand(e, view, cmd, state, "A control transfer in the shell loop is unverified.")
		}
	case "exit", "return":
		return w.exitOrReturn(e, view, cmd, state, name)
	case "shift":
		state.shift(cmd)
		return true
	case builtinSet:
		if w.replaceArguments(cmd.Words[1:], state) || state.applyShellOptions(cmd.Words[1:]) {
			return true
		}
	case builtinShopt:
		if hookKnownGlobOptions(cmd.Words[1:], *state) {
			return true
		}
	case builtinTrap:
		return w.registerTrap(e, view, cmd, state)
	case builtinUnset:
		if state.unsetScalars(cmd.Words[1:], pluginRootParameters[w.scope.Host]) {
			return true
		}
	case "cd":
		if state.lookupUnknown {
			state.cwd = ""
			return true
		}

		state.changeDirectory("")

		return true
	}

	if w.hasOpaqueEffects(name, cmd.Words[1:], *state) {
		return w.unverifiedCommand(e, view, cmd, state, "Shell command effects prevent resolving further source commands.")
	}

	if literal && hookHasSourceCommand(cmd, entrypoint) {
		return w.linkCommand(e, view, cmd, name, state, chain)
	}

	if !hookSourceKeepsDirectory(name) {
		state.cwd = ""
	}

	return true
}

func (w *hookSourceWalk) unverifiedExec(e *File, view source.View, cmd *shellsyntax.Command, state *hookSourceState) bool {
	if !state.lookupUnknown && len(cmd.Words) > 2 {
		if value, known := w.value(cmd.Words[2], *state, false); known {
			rel, reason := w.resolveFile(value, state.cwd)
			if candidate := w.scope.Files.LookupFile(rel); reason == "" && candidate != nil && candidate.Doc != nil {
				w.commandGap(e, view, cmd.Words[1].Span, "hook_source_exec_runtime_unverified",
					"Exec has a captured file argument, but its executable and dispatch are unverified.")

				*state = state.blockTrace()

				return false
			}
		}
	}

	return w.unverifiedCommand(e, view, cmd, state, "Shell command effects prevent resolving further source commands.")
}

func (w *hookSourceWalk) dispatchKnownCommand(e *File, view source.View, cmd *shellsyntax.Command, chain []report.SourceRef, state *hookSourceState, name string, literal bool) (bool, bool) {
	if state.lookupUnknown {
		return false, false
	}

	if literal {
		if state.hasFunction(name) {
			return w.callFunctions(e, view, cmd, name, chain, state), true
		}

		return false, false
	}

	value, known := w.value(cmd.Words[0], *state, false)
	if !known {
		return false, false
	}

	switch {
	case state.hasFunction(value):
		return w.callFunctions(e, view, cmd, value, chain, state), true
	case IsShellInterpreter(value) && len(hookSourceOperands(cmd.Words, value)) > 0:
		return w.linkCommand(e, view, cmd, value, state, chain), true
	default:
		return false, false
	}
}

func (w *hookSourceWalk) exitOrReturn(e *File, view source.View, cmd *shellsyntax.Command, state *hookSourceState, name string) bool {
	args := cmd.Words[1:]

	status, maySplit := hookPreviousStatus(args)
	if state.lookupUnknown || name == "return" && !state.canReturn || !status && !w.knownExitStatus(args, *state) {
		return w.unverifiedCommand(e, view, cmd, state, "An unverified shell exit or return prevents resolving further source commands.")
	}

	if maySplit {
		// An inherited IFS may split an unquoted status into multiple operands.
		// Keep the path where Bash rejects extra operands and resumes.
		stopped := state.clone()
		stopped.returned, stopped.exited = name == "return", name == "exit"
		*state = state.join(stopped)

		return true
	}

	state.returned = name == "return"
	state.exited = name == "exit"

	return false
}

func hookKnownGlobOptions(args []*shellsyntax.Word, state hookSourceState) bool {
	if !state.explicitBash || state.lookupUnknown || len(args) < 2 {
		return false
	}

	flag, _ := args[0].Literal()
	if flag != "-s" && flag != "-u" {
		return false
	}

	// Unrestricted lists already allow any number of iterations. The
	// captured-file walker visits dotfiles and guards launches with -f, so
	// these two options cannot add a target outside its candidate set.
	return !slices.ContainsFunc(args[1:], func(word *shellsyntax.Word) bool {
		name, _ := word.Literal()
		return name != "dotglob" && name != "nullglob"
	})
}

func hookPreviousStatus(args []*shellsyntax.Word) (status, maySplit bool) {
	if len(args) != 1 || args[0].Writes || len(args[0].Parts) != 1 {
		return false, false
	}

	part := args[0].Parts[0]
	if part.Kind != shellsyntax.PartParameter || part.Text != "?" || !part.PlainParameter {
		return false, false
	}

	return true, !part.Quoted
}

func (w *hookSourceWalk) hasOpaqueEffects(name string, args []*shellsyntax.Word, state hookSourceState) bool {
	switch name {
	case builtinEval:
		return !w.isLiteralPrint(args, state)
	default:
		return hookSourceOpaqueCommand(name)
	}
}

func (w *hookSourceWalk) directLaunch(e *File, view source.View, cmd *shellsyntax.Command, state *hookSourceState, chain []report.SourceRef) bool {
	if state.lookupUnknown {
		return false
	}

	value, known := w.value(cmd.Words[0], *state, false)
	if (!known || !hookLocalLaunchPath(value, state.cwd)) && !w.unquotedPluginPath(cmd.Words[0], *state) {
		return false
	}

	w.resolveCommand(e, view, cmd, "", *state, chain)

	return true
}

func hookLiteralLocalLaunch(name string, literal bool, state hookSourceState) bool {
	return literal && strings.HasPrefix(name, "./") && state.cwd != "" && !state.lookupUnknown
}

func hookLocalLaunchPath(value, cwd string) bool {
	return strings.HasPrefix(value, pluginRootMarker) || cwd != "" && strings.HasPrefix(value, "./")
}

func hookTrimmedPrefix(word *shellsyntax.Word, state hookSourceState, assignment bool) (string, bool) {
	if word == nil || word.Writes || len(word.Parts) != 1 {
		return "", false
	}

	part := word.Parts[0]
	if part.TrimPrefix == "" || !assignment && !part.Quoted {
		return "", false
	}

	value, known := state.parameter(part.Text)
	if !known || strings.IndexByte(value, 0) >= 0 {
		return "", false
	}

	return strings.TrimPrefix(value, part.TrimPrefix), true
}

func (w *hookSourceWalk) knownPluginDefault(part shellsyntax.Part, state hookSourceState) bool {
	return !state.rootUnknown && part.Quoted && part.Kind == shellsyntax.PartParameterValue && part.DefaultIfUnset &&
		rootParameter(w.scope.Host, part.Text, true)
}

func (w *hookSourceWalk) knownPluginRootPath(word *shellsyntax.Word, state hookSourceState) (string, bool) {
	if word == nil || len(word.Parts) == 0 {
		return "", false
	}

	first := word.Parts[0]
	if first.Kind == shellsyntax.PartParameterRequired {
		if !first.Quoted || state.rootUnknown || state.lookupUnknown || !rootParameter(w.scope.Host, first.Text, true) {
			return "", false
		}
	} else if word.Writes || !w.knownPluginDefault(first, state) {
		return "", false
	}

	var value strings.Builder
	value.WriteString(pluginRootValue)

	for _, part := range word.Parts[1:] {
		if part.Kind != shellsyntax.PartLiteral || !part.Quoted || strings.ContainsRune(part.Text, '\\') || value.Len()+len(part.Text) > maxHookSourceValue {
			return "", false
		}

		value.WriteString(part.Text)
	}

	return value.String(), true
}

func (w *hookSourceWalk) unverifiedCommand(e *File, view source.View, cmd *shellsyntax.Command, state *hookSourceState, message string) bool {
	w.commandGap(e, view, cmd.Span, "hook_source_command_unverified", message)

	*state = state.blockTrace()

	return false
}

func (w *hookSourceWalk) modifiedStatement(e *File, view source.View, cmd *shellsyntax.Command, chain []report.SourceRef, entrypoint bool, state *hookSourceState) bool {
	if w.traceRedirectedGroup(e, view, cmd, state, chain, entrypoint) {
		return !state.exited && !state.returned && !state.traceBlocked
	}

	if w.traceTemporaryEnvLaunch(e, view, cmd, *state, chain) {
		return true
	}

	if w.hookTraceableRedirectedLaunch(cmd, *state, entrypoint) {
		before := state.clone()
		state.hookOutput = state.hookOutput && hookKeepsOutput(cmd.Redirects)
		w.simpleStatement(e, view, cmd, chain, entrypoint, state)
		state.hookOutput = before.hookOutput
		*state = state.join(before)

		return !state.exited
	}

	if cmd.Group != nil || cmd.Prelude != nil || cmd.Subshell != nil || len(cmd.Alternatives) > 0 || len(cmd.Invalidates) > 0 {
		w.commandGap(e, view, cmd.Span, "hook_source_control_unverified", "Shell control flow prevents resolving further source commands.")

		*state = state.blockTrace()

		return false
	}

	if hookHasSourceCommand(cmd, entrypoint) {
		w.commandGap(e, view, cmd.Span, "hook_source_command_unverified", "Shell command modifiers prevent resolving this source command.")
		name, _ := cmd.Words[0].Literal()
		state.lookupUnknown = state.lookupUnknown || name == "source" || name == "."
	}

	if cmd.Declaration != "" && (cmd.Declaration != "export" || state.hasFunction("export")) {
		return w.unverifiedCommand(e, view, cmd, state, "Shell declarations can change assignment semantics in further source commands.")
	}

	if w.rootChanged(cmd) {
		state.rootUnknown = true
	}

	if hookFileOperationWithoutShellWrites(cmd, *state) {
		state.forgetFileBindings()
		return true
	}

	state.cwd, state.vars, state.positional = "", nil, hookSourceArguments{}
	state.kinds, state.bindingVersion = nil, nil

	if len(cmd.Words) > 0 {
		name, literal := cmd.Words[0].Literal()
		if !literal || state.hasFunction(name) || hookSourceOpaqueCommand(name) || name == "exit" || name == "return" {
			return w.unverifiedCommand(e, view, cmd, state, "Shell command modifiers prevent resolving this function or command.")
		}
	}

	return true
}

func (s *hookSourceState) forgetFileBindings() {
	s.cwd = ""
	if !s.prepareBindingWrite() {
		return
	}

	// External file operations do not rebind the shell's scalar values.
	// Keep the directory of this captured source, never an arbitrary
	// path to a file that could have just been replaced.
	sourceDir := path.Dir(s.sourcePath)
	for name, value := range s.vars {
		if strings.HasPrefix(sourceDir, pluginRootMarker) && value == sourceDir {
			continue
		}

		if name != "LC_ALL" && value != hostEnvironmentMarker && value != pluginRootValue && value != "false" && value != "true" && !decimalDigits(value) {
			delete(s.vars, name)
		}
	}

	for name, fact := range s.kinds {
		if fact.kind != hookDecimalScalar && fact.kind != hookBooleanCommand && !fact.indexedArray() {
			delete(s.kinds, name)
		}
	}
}

func hookFileOperationWithoutShellWrites(cmd *shellsyntax.Command, state hookSourceState) bool {
	if hookDirectoryOperation(cmd, state, "mkdir") || hookDirectoryOperation(cmd, state, "rmdir") {
		return true
	}

	if state.lookupUnknown || len(cmd.Assignments) != 0 || len(cmd.Words) < 2 || len(cmd.Redirects) == 0 {
		return false
	}

	name, _ := cmd.Words[0].Literal()
	if state.hasFunction(name) {
		return false
	}

	if name == "cat" || name == "tail" {
		return hookFileOutputReader(name, cmd)
	}

	if (name == "chmod" || name == "find") && hookFileMetadataCommand(cmd, name) {
		return true
	}

	if name == "grep" && !hookCommandWritesDuringExpansion(cmd) {
		return !slices.ContainsFunc(cmd.Redirects, func(r *shellsyntax.Redirect) bool {
			return !hookDiscardedOutput(r) && !hookGroupFileOutput(r) && !hookProcessFileOutput(r, state)
		})
	}

	if len(cmd.Words) != 3 {
		return false
	}

	if name == "cut" {
		option, _ := cmd.Words[1].Literal()
		fields, _ := cmd.Words[2].Literal()

		return strings.HasPrefix(option, "-d") && len(option) == 3 && strings.HasPrefix(fields, "-f") &&
			decimalDigits(strings.TrimPrefix(fields, "-f")) && hookKnownFileOutput(cmd.Redirects)
	}

	return hookQuietFileOperation(name, cmd)
}

func hookQuietFileOperation(name string, cmd *shellsyntax.Command) bool {
	if slices.ContainsFunc(cmd.Redirects, func(r *shellsyntax.Redirect) bool { return !hookDiscardedOutput(r) }) {
		return false
	}

	first, _ := cmd.Words[1].Literal()
	second, _ := cmd.Words[2].Literal()

	switch name {
	case "mkdir":
		return first == "-p" && hookSingleBracketWord(cmd.Words[2])
	case "cp":
		return hookTestOperand(cmd.Words[1]) && hookTestOperand(cmd.Words[2])
	case "mv":
		return first != "" && !strings.HasPrefix(first, "-") && second != "" && !strings.HasPrefix(second, "-")
	default:
		return false
	}
}

func hookDirectoryOperation(cmd *shellsyntax.Command, state hookSourceState, name string) bool {
	if state.lookupUnknown || state.hasFunction(name) || len(cmd.Assignments) != 0 || len(cmd.Words) != 3 {
		return false
	}

	head, _ := cmd.Words[0].Literal()
	separator, _ := cmd.Words[1].Literal()

	return head == name && separator == "--" && hookTestOperand(cmd.Words[2]) &&
		!slices.ContainsFunc(cmd.Redirects, func(r *shellsyntax.Redirect) bool { return !hookDiscardedOutput(r) })
}

func hookProcessFileOutput(r *shellsyntax.Redirect, state hookSourceState) bool {
	if !state.explicitBash || r.Op != shellsyntax.RedirectOutput || (r.FD != "" && r.FD != shellsyntax.StdoutFD && r.FD != shellsyntax.StderrFD) ||
		r.Target == nil || r.Target.Writes || r.Target.Expands || len(r.Target.Parts) != 2 {
		return false
	}

	prefix, id := r.Target.Parts[0], r.Target.Parts[1]

	// Field splitting may make the redirect fail, but a literal absolute
	// prefix followed by the process ID cannot mutate shell bindings.
	return prefix.Kind == shellsyntax.PartLiteral && strings.HasPrefix(prefix.Text, "/") &&
		id.Kind == shellsyntax.PartParameter && id.PlainParameter && id.Text == "$"
}

func hookFileOutputReader(name string, cmd *shellsyntax.Command) bool {
	if !hookKnownFileOutput(cmd.Redirects) {
		return false
	}

	if name == "cat" {
		return len(cmd.Words) == 2 && hookSingleBracketWord(cmd.Words[1])
	}

	if len(cmd.Words) != 4 {
		return false
	}

	option, _ := cmd.Words[1].Literal()

	return option == "-n" && hookSingleBracketWord(cmd.Words[2]) && hookSingleBracketWord(cmd.Words[3])
}

func hookKnownFileOutput(redirects []*shellsyntax.Redirect) bool {
	return !slices.ContainsFunc(redirects, func(r *shellsyntax.Redirect) bool {
		return !hookDiscardedOutput(r) && !hookGroupFileOutput(r)
	})
}

func (w *hookSourceWalk) skipStatement(e *File, view source.View, stmt *shellsyntax.Statement, entrypoint bool, state *hookSourceState) {
	for _, cmd := range stmt.Commands {
		if hookHasSourceCommand(cmd, entrypoint) || cmd.Group != nil || cmd.Subshell != nil || cmd.Prelude != nil || len(cmd.Alternatives) != 0 {
			w.commandGap(e, view, cmd.Span, "hook_source_control_unverified", "Shell control flow prevents resolving this source command.")
		}
	}

	// Background jobs run in a separate scope. An unverified foreground
	// statement may modify the current shell.
	if !stmt.Background && stmt.Next != shellsyntax.Background {
		*state = state.opaque()
	}
}

func hookCommandWritesDuringExpansion(cmd *shellsyntax.Command) bool {
	for _, word := range cmd.Words {
		if word.Writes {
			return true
		}
	}

	for _, assignment := range cmd.Assignments {
		if assignment.Value != nil && assignment.Value.Writes {
			return true
		}
	}

	for _, redirect := range cmd.Redirects {
		if redirect.Target != nil && redirect.Target.Writes || redirect.Body != nil && redirect.Body.Writes {
			return true
		}
	}

	return false
}

func (w *hookSourceWalk) runtimeSourceOperand(cmd *shellsyntax.Command, name string, state hookSourceState) bool {
	args := hookSourceOperands(cmd.Words, name)
	if len(args) == 0 || !hookWordHasSubstitution(args[0]) {
		return false
	}

	_, known := w.value(args[0], state, false)

	return !known
}

func hookWordHasSubstitution(word *shellsyntax.Word) bool {
	for range word.Substitutions() {
		return true
	}

	return false
}

func hookHasSourceCommand(cmd *shellsyntax.Command, entrypoint bool) bool {
	if len(cmd.Words) == 0 {
		return false
	}

	name, literal := cmd.Words[0].Literal()

	return name == "source" || name == "." || literal && (entrypoint && hookSourceLaunch(name) ||
		IsShellInterpreter(name) && len(hookSourceOperands(cmd.Words, name)) > 0)
}

func (w *hookSourceWalk) rootChanged(cmd *shellsyntax.Command) bool {
	for _, assignment := range cmd.Assignments {
		if rootParameter(w.scope.Host, assignment.Name, true) {
			return true
		}
	}

	if cmd.Declaration != "" {
		return true
	}

	if len(cmd.Words) == 0 {
		return false
	}

	verb, _ := cmd.Words[0].Literal()
	switch verb {
	case "export", "read", "mapfile", "readarray", "getopts", "let":
		return true
	case builtinPrintf:
		return hookPrintfMayWrite(cmd.Words[1:])
	}

	return false
}

func (w *hookSourceWalk) commandGap(e *File, view source.View, s source.Span, code, message string) {
	if span, err := view.Original(s); err == nil {
		if at := e.SourceRef(span); at != nil {
			w.gap(*at, code, message)
		}
	}
}

func hookSourceOpaqueCommand(name string) bool {
	switch name {
	case builtinAlias, builtinHash, builtinEval, builtinTrap, builtinExec, builtinCommand, builtinInvoker, builtinEnable,
		builtinShopt, builtinSet, builtinUnset, builtinDeclare, builtinLocal, builtinTypeset, builtinReadonly:
		return true
	default:
		return false
	}
}

// A literal empty action ignores SIGPIPE without installing shell code.
func hookIgnoresPipe(args []*shellsyntax.Word) bool {
	if len(args) != 2 {
		return false
	}

	action, literal := args[0].Literal()
	signal, _ := args[1].Literal()

	return literal && action == "" && (signal == "PIPE" || signal == "SIGPIPE")
}

func (w *hookSourceWalk) isLiteralPrint(args []*shellsyntax.Word, state hookSourceState) bool {
	if len(args) != 1 || state.lookupUnknown || state.hasFunction(builtinPrintf) {
		return false
	}

	text, known := w.value(args[0], state, false)
	if !known || len(text) > maxLiteralPrintBytes {
		return false
	}

	tree, err := shellsyntax.Parse(w.trace.work.Context, text)

	cmd, simple := SimpleShellCommand(tree)
	if err != nil || !simple || tree.Statements[0].Negated || len(cmd.Words) < 2 {
		return false
	}

	name, literal := cmd.Words[0].Literal()

	format, constant := cmd.Words[1].Literal()
	if !literal || name != builtinPrintf || !constant || format != "%s" && format != `%s\n` {
		return false
	}

	for _, word := range cmd.Words[2:] {
		if _, known := word.Literal(); !known {
			return false
		}
	}

	return true
}

// These options do not change which file a later explicit source names.
func (s *hookSourceState) applyShellOptions(words []*shellsyntax.Word) bool {
	if s.lookupUnknown || len(words) == 0 {
		return false
	}

	noglob := s.noglob

	for i := 0; i < len(words); i++ {
		option, known := words[i].Literal()
		switch {
		case !known:
			return false
		case option == "+f":
			noglob = false
			continue
		case option == "+e":
			continue
		}

		if len(option) < 2 || option[0] != '-' || strings.Trim(option[1:], "eECfuoxv") != "" {
			return false
		}

		noglob = noglob || strings.ContainsRune(option, 'f')
		if strings.ContainsRune(option, 'o') {
			i++
			if i >= len(words) || option[len(option)-1] != 'o' {
				return false
			}

			switch name, _ := words[i].Literal(); name {
			case "noglob":
				noglob = true
			case "pipefail":
			default:
				return false
			}
		}
	}

	s.noglob = noglob

	return true
}

func hookSourceKeepsDirectory(name string) bool {
	switch name {
	case builtinNoop, builtinTrue, builtinFalse, builtinEcho, builtinPrintf, builtinTest, builtinBracketTest,
		language.ExecutableBash, language.ExecutableSh, language.ExecutableDash, language.ExecutableZsh, language.ExecutableKsh,
		builtinEval, builtinTrap:
		return true
	default:
		return false
	}
}

func (w *hookSourceWalk) linkCommand(e *File, view source.View, cmd *shellsyntax.Command, name string, state *hookSourceState, chain []report.SourceRef) bool {
	if state.lookupUnknown {
		return w.unverifiedCommand(e, view, cmd, state, "Earlier shell code can change which shell command is called.")
	}

	next, ok := w.resolveCommand(e, view, cmd, name, *state, chain)
	if name != "source" && name != "." {
		return true
	}

	if !ok {
		*state = state.opaque()
		return true
	}

	next.canReturn = state.canReturn

	next.sourcePath = state.sourcePath
	if args := hookSourceOperands(cmd.Words, name); len(args) > 1 {
		next.positional = hookSourceArguments{}
		if w.hasFixedArgument(args[1:], *state) {
			next.positional = state.positional
		}
	}

	*state = next

	return !state.exited && !state.traceBlocked
}

func (w *hookSourceWalk) resolveCommand(e *File, view source.View, cmd *shellsyntax.Command, name string, state hookSourceState, chain []report.SourceRef) (hookSourceState, bool) {
	if w.trace.work.Stopped() {
		return state.blockTrace(), false
	}

	span, err := view.Original(cmd.Span)
	if err != nil {
		return state, false
	}

	at := e.SourceRef(span)
	if at == nil {
		return state, false
	}

	args := hookSourceOperands(cmd.Words, name)
	isSource := name == "source" || name == "."

	if len(args) == 0 {
		if isSource {
			w.gap(*at, "hook_source_command_unverified", "Shell source options or operands could not be determined statically.")
		}

		return state, false
	}

	operand := args[0]

	value, known := w.value(operand, state, false)
	conditionalRoot := false

	if !known && w.unquotedPluginPath(operand, state) {
		value, known = w.value(operand, state, true)

		assumedLaunch := e == w.config && w.rootLaunch == cmd && (name == "" || IsShellInterpreter(name))
		if !assumedLaunch && !w.singleFieldRoot(e, state) {
			conditionalRoot = true

			w.commandGap(e, view, operand.Parts[0].Span, "hook_source_unquoted_root",
				hookUnquotedRootMessage)
		}
	}

	if !known {
		if !isSource && !IsShellInterpreter(name) {
			return state, false
		}

		w.gap(*at, "hook_source_dynamic", "A shell source path could not be determined statically.")

		return state, false
	}

	if strings.HasPrefix(value, pluginRootValue) && state.rootUnknown {
		w.gap(*at, "hook_source_dynamic", "A shell source path could not be determined statically.")
		return state, false
	}

	rel, reason := w.resolveFile(value, state.cwd)
	if reason != "" {
		w.gap(*at, reason, "A shell source path could not be resolved within the captured plugin.")
		return state, false
	}

	steps := make([]report.SourceRef, 0, len(chain)+1)
	steps = append(steps, chain...)
	steps = append(steps, *at)

	direct := !isSource && !IsShellInterpreter(name)
	arguments := state.positional

	if !isSource || len(args) > 1 {
		arguments = w.arguments(args[1:], state)
	}

	if !isSource {
		child := hookSourceState{cwd: state.cwd, rootUnknown: state.rootUnknown, hookOutput: state.hookOutput && hookKeepsOutput(cmd.Redirects)}
		w.inheritHostEnvironment(&child, state, cmd.Assignments)
		state = child

		state.scriptPath = value
		state.explicitBash = w.knownLaunchBash(rel, steps, name, direct)

		if e == w.config && w.rootLaunch == cmd && len(chain) == 0 {
			w.seedHookLocale(&state)
		}
	}

	state.canReturn = isSource
	state.sourcePath = value
	state.positional = arguments

	next, checked := w.follow(rel, state, steps, direct)

	return next, checked && !conditionalRoot
}

const hookUnquotedRootMessage = "An unquoted plugin root can split or expand before the shell resolves this file. Quote the handler path as a single shell argument."

func (w *hookSourceWalk) unquotedPluginPath(word *shellsyntax.Word, state hookSourceState) bool {
	host := w.scope.Host

	return !state.rootUnknown && !state.lookupUnknown && (word.HasUnquotedPluginRootPath(pluginRootParameters[host]) ||
		host == report.HostCodex && word.HasUnquotedPluginRootPath(codexHookRootAlias))
}

func (w *hookSourceWalk) singleFieldRoot(e *File, state hookSourceState) bool {
	ifs, known := state.vars[envIFS]
	// The host may substitute placeholders in the command template before
	// the shell starts. These settings only prove shell expansion in files.
	return e != w.config && state.noglob && known && ifs == ""
}

func (w *hookSourceWalk) knownLaunchBash(rel string, steps []report.SourceRef, name string, direct bool) bool {
	if !direct {
		return name == language.ExecutableBash || name == language.BinBash || name == language.UserBinBash || name == bashExecutable
	}

	handler := w.scope.Files.LookupFile(rel)

	if handler == nil || handler.Doc == nil {
		return false
	}

	firstLine, _, _ := strings.Cut(handler.Doc.Artifact().Content(), "\n")

	shebang, ok := strings.CutPrefix(firstLine, "#!")
	if ok {
		switch strings.Join(strings.Fields(shebang), " ") {
		case language.BinBash, language.UserBinBash, envBashShebang:
			return true
		}
	}

	return w.canCheckBashFallback(handler, steps)
}

func hookSourceOperands(words []*shellsyntax.Word, name string) []*shellsyntax.Word {
	if name != "source" && name != "." && !IsShellInterpreter(name) {
		return words
	}

	args := words[1:]
	if IsShellInterpreter(name) {
		index := shellsyntax.FileArgumentIndex(len(args), func(i int) (string, bool) { return args[i].Literal() })
		if index < 0 {
			return nil
		}

		return args[index:]
	}

	if len(args) > 0 {
		if flag, _ := args[0].Literal(); flag == "--" {
			args = args[1:]
		} else if strings.HasPrefix(flag, "-") {
			return nil
		}
	}

	return args
}

type hookSourceArgument struct {
	value string
	known bool
}

type hookSourceArguments struct {
	values []hookSourceArgument
	exact  bool
}

func (s *hookSourceState) shift(cmd *shellsyntax.Command) {
	if count := hookShiftCount(cmd); !s.lookupUnknown && count > 0 {
		if count <= len(s.positional.values) {
			s.positional.values = s.positional.values[count:]
			return
		}

		if s.positional.exact {
			return
		}
	}

	s.positional = hookSourceArguments{}
}

func (s hookSourceState) expandParameter(part shellsyntax.Part) (string, bool) {
	if part.Kind == shellsyntax.PartParameterBashSourceDir {
		// Bash removes the shortest matching suffix without normalizing dots.
		slash := strings.LastIndexByte(s.sourcePath, '/')
		if !s.explicitBash || slash < 0 {
			return "", false
		}

		return s.sourcePath[:slash], true
	}

	if part.Kind == shellsyntax.PartParameterBashSource {
		return s.sourcePath, s.sourcePath != "" && s.explicitBash
	}

	if part.Kind == shellsyntax.PartParameterDefaultEmpty && s.positional.exact {
		if index, err := strconv.Atoi(part.Text); err == nil && index > len(s.positional.values) {
			return "", true
		}
	}

	value, ok := s.parameter(part.Text)
	if !ok {
		return "", false
	}

	if value == "" && part.Kind == shellsyntax.PartParameterDefaultDot {
		return ".", true
	}

	if part.Kind == shellsyntax.PartParameterScriptDir {
		if !strings.HasPrefix(value, pluginRootMarker) {
			return "", false
		}

		return path.Dir(value), true
	}

	return value, true
}

func (w *hookSourceWalk) replaceAll(part shellsyntax.Part, state hookSourceState) (string, bool) {
	value, known := state.parameter(part.Text)
	if !known || rootParameter(w.scope.Host, part.Text, true) && !state.rootUnknown || strings.IndexByte(value, 0) >= 0 {
		// Symbolic plugin roots and interpreters cannot be substituted as bytes.
		return "", false
	}

	r := part.Replacement
	if len(value)+(len(r.Value)-len(r.Pattern))*strings.Count(value, r.Pattern) > maxHookSourceValue {
		return "", false
	}

	return strings.ReplaceAll(value, r.Pattern, r.Value), true
}

func (s hookSourceState) parameter(name string) (string, bool) {
	if name == "0" {
		return s.scriptPath, s.scriptPath != ""
	}

	if value, ok := s.vars[name]; ok {
		return value, value != hostEnvironmentMarker
	}

	if name == "BASH" && s.explicitBash {
		return bashExecutable, true
	}

	if index, err := strconv.Atoi(name); err == nil && index > 0 && index <= len(s.positional.values) {
		arg := s.positional.values[index-1]
		return arg.value, arg.known
	}

	return "", false
}

func (w *hookSourceWalk) arguments(words []*shellsyntax.Word, state hookSourceState) hookSourceArguments {
	args := make([]hookSourceArgument, 0, min(len(words), maxHookArguments))
	for _, word := range words {
		if len(args) == maxHookArguments {
			return hookSourceArguments{values: args}
		}

		if hookQuotedPositionalSpread(word) {
			remaining := min(len(state.positional.values), maxHookArguments-len(args))
			args = append(args, state.positional.values[:remaining]...)

			if !state.positional.exact || remaining < len(state.positional.values) {
				return hookSourceArguments{values: args}
			}

			continue
		}

		value, known := w.value(word, state, false)
		if !known && !hookFixedArgument(word) {
			// Later arguments can move when this word splits or globs.
			return hookSourceArguments{values: args}
		}

		args = append(args, hookSourceArgument{value, known})
	}

	return hookSourceArguments{values: args, exact: true}
}

func hookQuotedPositionalSpread(word *shellsyntax.Word) bool {
	return len(word.Parts) == 1 && word.Parts[0].Kind == shellsyntax.PartParameter && word.Parts[0].Text == "@" && word.Parts[0].Quoted
}

func (w *hookSourceWalk) hasFixedArgument(words []*shellsyntax.Word, state hookSourceState) bool {
	for _, word := range words {
		if _, known := w.value(word, state, false); known || hookFixedArgument(word) {
			return true
		}
	}

	return false
}

func hookFixedArgument(word *shellsyntax.Word) bool {
	if word.Expands {
		return false
	}

	for _, part := range word.Parts {
		if part.Kind != shellsyntax.PartLiteral && (!part.Quoted || part.Text == "@" || part.Text == "*") {
			return false
		}
	}

	return true
}

// IsShellInterpreter reports whether the command uses the supported shell file syntax.
func IsShellInterpreter(name string) bool {
	switch name {
	case language.ExecutableBash, language.ExecutableSh, language.ExecutableDash, language.ExecutableZsh, language.ExecutableKsh, language.BinBash, language.BinSh, language.UserBinBash, language.UserBinSh, bashExecutable:
		return true
	default:
		return false
	}
}

func hookSourceLaunch(name string) bool {
	return IsShellInterpreter(name) || strings.HasPrefix(name, "./") || strings.HasPrefix(name, "../") || name == ""
}

func (w *hookSourceWalk) knownExitStatus(args []*shellsyntax.Word, state hookSourceState) bool {
	switch len(args) {
	case 0:
		return true
	case 1:
		value, known := w.value(args[0], state, false)
		_, err := strconv.ParseInt(value, 10, 64)

		return known && err == nil
	default:
		return false
	}
}

func (w *hookSourceWalk) directory(args []*shellsyntax.Word, state hookSourceState) string {
	if len(args) != 1 {
		return ""
	}

	value, known := w.value(args[0], state, false)
	if !known || state.rootUnknown && strings.HasPrefix(value, pluginRootValue) {
		return ""
	}

	rel, reason := w.resolve(value, state.cwd)
	if reason != "" {
		return ""
	}

	return rel
}

func (w *hookSourceWalk) resolveFile(value, cwd string) (string, string) {
	_, base := path.Split(value)
	if base == "" || base == "." || base == ".." {
		return "", "hook_source_path_unverified"
	}

	if !strings.HasPrefix(value, "/") && !strings.HasPrefix(value, pluginRootMarker) && strings.Contains(value, "/") {
		value = "./" + value
	}

	return w.resolve(value, cwd)
}

func (w *hookSourceWalk) resolve(value, cwd string) (string, string) {
	var candidate string

	switch {
	case value == pluginRootValue:
		candidate = "."
	case strings.HasPrefix(value, pluginRootMarker):
		candidate = strings.TrimPrefix(value, pluginRootMarker)
		if candidate == "" {
			candidate = "."
		}
	case strings.HasPrefix(value, "./") || strings.HasPrefix(value, "../") || value == "." || value == "..":
		if cwd == "" {
			return "", "hook_source_cwd_unknown"
		}

		candidate = path.Join(cwd, value)
	default:
		return "", "hook_source_path_unverified"
	}

	rel, reason := artifactpath.Reference(candidate, false)
	if reason != "" {
		return "", "hook_source_path_unverified"
	}

	return rel, ""
}

func (w *hookSourceWalk) follow(rel string, state hookSourceState, chain []report.SourceRef, direct bool) (hookSourceState, bool) {
	trace := w.trace

	state.work = trace.work
	if trace.work.Stopped() {
		return state.blockTrace(), false
	}

	last := chain[len(chain)-1]
	if len(chain) > maxHookSourceDepth || len(trace.sources.Paths) >= trace.references {
		w.gap(last, "hook_source_limit", "The shell source path budget was exhausted.")
		return state, false
	}

	e := w.scope.Files.LookupFile(rel)
	if e == nil || e.Doc == nil {
		w.gap(last, "hook_source_not_captured", "A referenced shell file was not captured in the plugin.")
		return state, false
	}

	if w.active[e.Meta.Path] {
		w.gap(last, "hook_source_cycle", "A cycle was found in local shell source references.")
		return state, false
	}

	text := e.Doc.Artifact().Content()
	if direct && e.Meta.Executable {
		if lang := runtimeShebang(text); lang != "" {
			var firstArg hookSourceArgument
			if len(state.positional.values) > 0 {
				firstArg = state.positional.values[0]
			}

			w.recordRuntimeScript(e, rel, lang, firstArg, -1, chain)

			return state, true
		}
	}

	if direct && !hasShellShebang(text) && !w.canCheckBashFallback(e, chain) {
		w.gap(last, "hook_source_interpreter_unverified", "The interpreter of a directly launched file could not be verified as shell.")
		return state, false
	}

	w.origins[e.Meta.Path] = e.Doc

	*e.Doc = e.Doc.WithHookSourceShell(trace.work.Context)

	unit, ok := hookSourceUnit(e.Doc.Units())
	if !ok {
		w.gap(last, "hook_source_unparsed", "A referenced shell file could not be parsed.")
		return state, false
	}

	tree, _ := unit.Tree.(parse.ShellTree)

	partial := tree.ExecutionError != nil && (tree.DeclarationError != nil || tree.Declarations == nil)
	if partial {
		w.gap(last, "hook_source_unparsed", "A referenced shell file could not be parsed completely.")
	}

	root := hookSourceTree(tree)
	trace.sources.Paths = append(trace.sources.Paths, Path{
		Target: e.Meta.Path, Event: w.event, HostOutput: state.hookOutput,
		Steps: chain, Exclude: hookFunctionSpans(unit.View, root),
	})
	w.active[e.Meta.Path] = true
	next := w.commands(e, unit.View, root, state.child(), chain, false).resume(state)
	delete(w.active, e.Meta.Path)

	return next, !partial
}

func (w *hookSourceWalk) canCheckBashFallback(e *File, chain []report.SourceRef) bool {
	// A captured executable text file with no shebang may be read as a shell
	// script by an explicitly selected Bash. This models only that launch.
	return w.bashFallback && len(chain) == 1 && e.Meta.Executable && e.Meta.Kind == report.FileKindText &&
		!strings.HasPrefix(e.Doc.Artifact().Content(), "#!")
}

func hasShellShebang(text string) bool {
	hint, ok := language.Shebang(text)
	return ok && hint.Language == language.Shell
}

func hookSourceTree(tree parse.ShellTree) *shellsyntax.File {
	if tree.DeclarationError == nil && tree.Declarations != nil {
		return tree.Declarations
	}

	return tree.Tree
}

func hookSourceUnit(units []document.Unit) (document.Unit, bool) {
	for _, unit := range units {
		if unit.Origin == "file" && unit.Language == language.Shell {
			_, ok := unit.Tree.(parse.ShellTree)
			return unit, ok
		}
	}

	return document.Unit{}, false
}

func (w *hookSourceWalk) gap(ref report.SourceRef, code, message string) {
	trace := w.trace

	line, column := 0, 0
	if doc := w.origins[ref.Path]; doc != nil {
		line, column, _ = doc.Index().Position(ref.ByteStart)
	}

	diagnostic := report.Diagnostic{
		Code: code, Path: ref.Path, Line: line, Column: column, Message: message, AffectsScope: true,
	}

	if _, seen := trace.seen[diagnostic]; seen {
		return
	}

	if len(trace.sources.Diagnostics) >= trace.references {
		trace.diagnosticLimit()
		return
	}

	if trace.seen == nil {
		trace.seen = make(map[report.Diagnostic]struct{})
	}

	trace.seen[diagnostic] = struct{}{}
	trace.sources.Diagnostics = append(trace.sources.Diagnostics, diagnostic)
}

// Only a standalone quoted expansion preserves one argument per element.
func expandLiteralCommandArray(cmd *shellsyntax.Command, state *hookSourceState) *shellsyntax.Command {
	if !state.explicitBash || len(cmd.Words[0].Parts) != 1 {
		return cmd
	}

	part := cmd.Words[0].Parts[0]
	if !part.Quoted || part.Kind != shellsyntax.PartParameterArrayAll {
		return cmd
	}

	value := state.kinds[part.Text].literalArray
	if value == nil {
		return cmd
	}

	expanded := *cmd
	expanded.Words = append(slices.Clone(value.ArrayWords), cmd.Words[1:]...)

	return &expanded
}
