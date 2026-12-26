package hooktrace

import "github.com/skarm/scout/internal/syntax/shellsyntax"

const maxHookLocals = 128

func (w *hookSourceWalk) bindDefaultAssignment(cmd *shellsyntax.Command, state *hookSourceState) bool {
	if len(cmd.Words) != 2 || len(cmd.Words[1].Parts) != 1 || len(cmd.Redirects) != 0 ||
		len(cmd.Assignments) != 0 || state.lookupUnknown || state.hasFunction(builtinNoop) {
		return false
	}

	part := cmd.Words[1].Parts[0]
	if part.Kind != shellsyntax.PartParameterAssignDefault || state.readonly[part.Text] ||
		!hookLocalVariable(part.Text, pluginRootParameters[w.scope.Host]) || state.kinds[part.Text].indexedArray() {
		return false
	}

	// A missing binding in the analysis can be a nonempty inherited value.
	current, known := state.parameter(part.Text)
	value, literal := part.Operand.Literal()

	if !known {
		if !literal || !decimalDigits(value) || !w.decimalBinding(part.Text, *state) {
			state.bindValue(part.Text, "", false)
		}
	} else if current == "" {
		state.bindValue(part.Text, value, literal)

		if literal && decimalDigits(value) {
			state.markDecimal(part.Text)
		}
	}

	return true
}

type hookSourceLocal struct {
	shadowed     hookSourceArgument
	shadowedFact hookVariableFact
	maybe        bool // only some paths declared the local
}

func (w *hookSourceWalk) bindShellDeclaration(cmd *shellsyntax.Command, state *hookSourceState) bool {
	switch cmd.Declaration {
	case builtinDeclare:
		return w.bindIndexedDeclaration(cmd, state)
	case builtinLocal:
		return w.bindLocals(cmd, state)
	case builtinReadonly:
		return w.bindReadonly(cmd, state)
	default:
		return false
	}
}

// A top-level Bash declaration with just -a and a literal initializer
// has the same binding as a standalone indexed array assignment.
func (w *hookSourceWalk) bindIndexedDeclaration(cmd *shellsyntax.Command, state *hookSourceState) bool {
	if !state.explicitBash || state.locals != nil || state.lookupUnknown || state.hasFunction(builtinDeclare) ||
		len(cmd.DeclarationArgs) != 1 || len(cmd.Assignments) != 1 || len(cmd.Invalidates) != 0 {
		return false
	}

	option, known := cmd.DeclarationArgs[0].Literal()
	a := cmd.Assignments[0]

	if !known || option != "-a" || cmd.DeclarationArgs[0].Span.Start >= a.Span.Start ||
		a.Value == nil || !a.Value.IndexedArray || !a.Value.LiteralElements ||
		state.readonly[a.Name] || !hookLocalVariable(a.Name, pluginRootParameters[w.scope.Host]) {
		return false
	}

	w.bind(cmd, state)

	return true
}

// Only bare scalar initializers are modeled. Later writes to a possibly
// locked name must not be used as facts, even if execution continues.
func (w *hookSourceWalk) bindReadonly(cmd *shellsyntax.Command, state *hookSourceState) bool {
	if state.lookupUnknown || state.hasFunction(builtinReadonly) || len(cmd.DeclarationArgs) != 0 ||
		len(state.readonly)+len(cmd.Assignments) > maxHookLocals {
		return false
	}

	root := pluginRootParameters[w.scope.Host]

	names := make(map[string]bool, len(cmd.Assignments))
	for _, assignment := range cmd.Assignments {
		if _, literal := assignment.Value.Literal(); !literal || names[assignment.Name] ||
			state.readonly[assignment.Name] || !hookLocalVariable(assignment.Name, root) {
			return false
		}

		names[assignment.Name] = true
	}

	w.bind(cmd, state)

	if state.readonly == nil {
		state.readonly = names
	} else {
		for name := range names {
			state.readonly[name] = true
		}
	}

	return true
}

func (w *hookSourceWalk) bindLocals(cmd *shellsyntax.Command, state *hookSourceState) bool {
	if !w.canBindLocals(cmd, *state) {
		return false
	}

	// All initializers expand against the bindings before the declaration.
	values := make([]struct {
		arg  hookSourceArgument
		kind hookVariableKind
	}, len(cmd.Assignments))

	for i, assignment := range cmd.Assignments {
		values[i].arg.value, values[i].arg.known = w.value(assignment.Value, *state, true)
		values[i].kind = w.assignmentKind(assignment.Value, *state)
	}

	for i, assignment := range cmd.Assignments {
		state.declareLocal(assignment.Name, assignment.Value != nil, values[i].arg)

		if state.traceBlocked {
			return false
		}

		if values[i].kind != 0 {
			state.markAssignmentKind(assignment, values[i].kind)

			if state.traceBlocked {
				return false
			}
		}
	}

	return true
}

func (w *hookSourceWalk) canBindLocals(cmd *shellsyntax.Command, state hookSourceState) bool {
	if state.locals == nil || state.lookupUnknown || state.hasFunction(builtinLocal) ||
		len(cmd.Assignments) > maxHookLocals || !hookLocalsFit(state.locals, cmd.Assignments, func(a shellsyntax.Assignment) string { return a.Name }) {
		return false
	}

	root := pluginRootParameters[w.scope.Host]
	if cmd.ComplexLocal {
		return state.explicitBash && hookLocalArrayInitializers(cmd, state, root)
	}

	for _, assignment := range cmd.Assignments {
		if assignment.Name == envIFS && state.explicitBash && !state.readonly[envIFS] &&
			hookLiteralAssignmentWord(assignment.Value) && !assignment.Value.IndexedArray {
			continue
		}

		if !hookLocalVariable(assignment.Name, root) {
			return false
		}
	}

	return true
}

// A redeclaration uses the existing local slot. Check the entire batch before
// binding any values, including repeated names within a loop body.
func hookLocalsFit[T any](locals map[string]hookSourceLocal, batch []T, name func(T) string) bool {
	if len(locals)+len(batch) <= maxHookLocals {
		return true
	}

	added := make(map[string]bool)

	for _, item := range batch {
		key := name(item)
		if _, exists := locals[key]; exists || added[key] {
			continue
		}

		if len(locals)+len(added) >= maxHookLocals {
			return false
		}

		added[key] = true
	}

	return true
}

// Allow only a leading -a and complete indexed initializers. Word
// operands, appends, extra attributes and repeated names stay unverified.
func hookLocalArrayInitializers(cmd *shellsyntax.Command, state hookSourceState, root string) bool {
	if len(cmd.DeclarationArgs) != 1 || len(cmd.Assignments) == 0 || len(cmd.Invalidates) != 0 {
		return false
	}

	flag := cmd.DeclarationArgs[0]
	if option, ok := flag.Literal(); !ok || option != "-a" {
		return false
	}

	seen := make(map[string]bool, len(cmd.Assignments))
	for _, a := range cmd.Assignments {
		if flag.Span.Start >= a.Span.Start || a.Value == nil || !a.Value.IndexedArray ||
			seen[a.Name] || state.readonly[a.Name] || !hookLocalVariable(a.Name, root) {
			return false
		}

		seen[a.Name] = true
	}

	return true
}

func hookLocalVariable(name, root string) bool {
	switch name {
	case "DIRSTACK", "EPOCHREALTIME", "EPOCHSECONDS", "EUID", "FUNCNAME", "GROUPS", "LINENO", "PIPESTATUS",
		"PPID", "RANDOM", "SECONDS", "SRANDOM", "UID", "_":
		return false
	default:
		return hookOrdinaryVariable(name, root)
	}
}

func (s *hookSourceState) unsetScalars(words []*shellsyntax.Word, root string) bool {
	// A top-level sourced file can return but shares the caller's globals.
	// Inside a function, unset may expose an outer binding.
	if s.lookupUnknown || s.locals != nil || len(words) == 0 {
		return false
	}

	for _, word := range words {
		name, known := word.Literal()
		if !known || !hookVariableName(name) || !hookLocalVariable(name, root) || s.hasFunction(name) || s.readonly[name] {
			return false
		}
	}

	for _, word := range words {
		name, _ := word.Literal()
		s.bindValue(name, "", false)
	}

	return true
}

func (s *hookSourceState) declareLocal(name string, initialized bool, value hookSourceArgument) {
	local, exists := s.locals[name]
	switch {
	case !exists:
		local.shadowed.value, local.shadowed.known = s.vars[name]
		// Only data properties survive a nested call. Filesystem and lookup
		// facts can become stale while a variable is shadowed.
		if fact := s.kinds[name]; fact.kind == hookDecimalScalar || fact.indexedArray() {
			local.shadowedFact = fact
		}
	case local.maybe:
		// Some paths may have assigned to the outer variable since the join.
		local = hookSourceLocal{}
	case !initialized:
		return // a bare redeclaration keeps the existing local value
	}

	s.locals[name] = local
	s.bindValue(name, value.value, value.known)
}

func (s *hookSourceState) joinLocals(other hookSourceState) {
	if s.lookupUnknown || s.locals == nil || other.locals == nil {
		s.locals = nil
		return
	}

	for name, local := range s.locals {
		next, exists := other.locals[name]
		if local.shadowed != next.shadowed {
			local.shadowed = hookSourceArgument{}
		}

		if local.shadowedFact != next.shadowedFact {
			local.shadowedFact = hookVariableFact{}
		}

		local.maybe = local.maybe || next.maybe || !exists
		s.locals[name] = local
	}

	for name := range other.locals {
		if _, exists := s.locals[name]; !exists {
			if len(s.locals) >= maxHookLocals {
				*s = s.opaque()
				return
			}

			s.locals[name] = hookSourceLocal{maybe: true}
		}
	}
}

func (s *hookSourceState) restoreLocals(caller map[string]hookSourceLocal) {
	if s.lookupUnknown {
		s.locals = nil
		return
	}

	for name, local := range s.locals {
		s.bindValue(name, local.shadowed.value, !local.maybe && local.shadowed.known)

		if !local.maybe && local.shadowedFact.kind != 0 {
			s.markVariable(name, local.shadowedFact)
		}
	}

	s.locals = caller
}
