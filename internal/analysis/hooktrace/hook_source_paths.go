package hooktrace

import (
	"path"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/artifactpath"
	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

func (w *hookSourceWalk) hookPathSubstitution(part shellsyntax.Part, state hookSourceState, assignment bool) (string, bool) {
	if part.Tree == nil || state.lookupUnknown || state.rootUnknown || !assignment && !part.Quoted {
		return "", false
	}

	if value, ok := w.hookDirname(part.Tree, state); ok {
		return value, true
	}

	if assignment && hookNotifierLookup(part.Tree, state) {
		return hookNotifierExecutable, true
	}

	stmts := part.Tree.Statements
	if len(stmts) != 2 || stmts[0].Next != shellsyntax.AndThen || !hookDirectoryChange(stmts[0], state) ||
		!hookKnownStatus(stmts[1], state, "pwd") {
		return "", false
	}

	args := stmts[0].Commands[0].Words[1:]
	if len(args) != 1 {
		return "", false
	}

	value, ok := w.value(args[0], state, false)
	if !ok || value != pluginRootValue && !strings.HasPrefix(value, pluginRootMarker) {
		return "", false
	}

	if value == pluginRootValue {
		return value, true
	}

	rel, known := w.capturedHookDirectory(value)
	if !known {
		return "", false
	}

	return path.Join(pluginRootValue, rel), true
}

func hookDirectoryChange(stmt *shellsyntax.Statement, state hookSourceState) bool {
	if len(stmt.Commands) != 1 || len(stmt.Commands[0].Words) == 0 {
		return false
	}

	cmd := stmt.Commands[0]
	if len(cmd.Redirects) == 0 {
		return hookKnownStatus(stmt, state, "cd")
	}

	r := cmd.Redirects[0]
	name, _ := cmd.Words[0].Literal()

	return len(cmd.Redirects) == 1 && r.Op == shellsyntax.RedirectOutput && r.FD == shellsyntax.StderrFD &&
		hookDiscardedOutput(r) && name == "cd" && len(cmd.Assignments) == 0 && !stmt.Negated &&
		!stmt.Background && stmt.Next != shellsyntax.Background && !state.lookupUnknown && !state.hasFunction(name)
}

func (w *hookSourceWalk) hookDirname(tree *shellsyntax.File, state hookSourceState) (string, bool) {
	cmd, simple := SimpleShellCommand(tree)
	if !simple || tree.Statements[0].Negated || tree.Statements[0].Background || len(cmd.Words) != 2 ||
		state.hasFunction("dirname") {
		return "", false
	}

	head, _ := cmd.Words[0].Literal()
	if head != "dirname" {
		return "", false
	}

	value, ok := w.value(cmd.Words[1], state, false)
	if !ok || !strings.HasPrefix(value, pluginRootMarker) {
		return "", false
	}

	rel, reason := w.resolveFile(value, "")
	if reason != "" || value != pluginRootMarker+rel {
		return "", false
	}

	return path.Dir(value), true
}

func (w *hookSourceWalk) capturedHookDirectory(value string) (string, bool) {
	// Each entered directory must have evidence in the capture before
	// normalizing .., which otherwise could mask a missing component.
	dir := "."

	for component := range strings.SplitSeq(strings.TrimPrefix(value, pluginRootMarker), "/") {
		switch component {
		case "", ".":
		case "..":
			if dir == "." {
				return "", false
			}

			dir = path.Dir(dir)
		default:
			if _, reason := artifactpath.Reference(component, false); reason != "" {
				return "", false
			}

			dir = path.Join(dir, component)
			if !w.scope.Files.HasDirectory(dir) {
				return "", false
			}
		}
	}

	return dir, true
}

func (w *hookSourceWalk) hookTraceableRedirectedLaunch(cmd *shellsyntax.Command, state hookSourceState, entrypoint bool) bool {
	if state.lookupUnknown || len(cmd.Words) == 0 || len(cmd.Assignments) != 0 || len(cmd.Redirects) == 0 {
		return false
	}

	name, known := cmd.Words[0].Literal()
	definitions, function := state.functions[name]
	value, resolved := w.value(cmd.Words[0], state, false)

	if function && len(definitions) == 0 ||
		!(known && (function || hookHasSourceCommand(cmd, entrypoint)) || resolved && hookLocalLaunchPath(value, state.cwd)) {
		return false
	}

	for _, redirect := range cmd.Redirects {
		if !hookDiscardedOutput(redirect) && !(function && hookFunctionRedirect(redirect, state)) {
			return false
		}
	}

	return true
}

func hookFunctionRedirect(r *shellsyntax.Redirect, state hookSourceState) bool {
	return hookFreshTemporaryRedirect(r, state) || r.Op == shellsyntax.RedirectInput && (r.FD == "" || r.FD == shellsyntax.StdinFD) &&
		r.Target != nil && hookTestOperand(r.Target)
}

func hookFreshTemporaryRedirect(r *shellsyntax.Redirect, state hookSourceState) bool {
	if r.Op != shellsyntax.RedirectOutput || r.FD != "" && r.FD != shellsyntax.StdoutFD || r.Target == nil || r.Target.Writes ||
		r.Target.Expands || len(r.Target.Parts) != 1 {
		return false
	}

	part := r.Target.Parts[0]

	return part.Kind == shellsyntax.PartParameter && part.PlainParameter && part.Quoted && state.kinds[part.Text].kind == hookFreshTemporary
}

func (w *hookSourceWalk) traceTemporaryEnvLaunch(e *File, view source.View, cmd *shellsyntax.Command, state hookSourceState, chain []report.SourceRef) bool {
	if state.lookupUnknown || cmd.Declaration != "" || len(cmd.Assignments) == 0 || len(cmd.Words) < 2 {
		return false
	}

	name, _ := cmd.Words[0].Literal()
	if !IsShellInterpreter(name) || state.hasFunction(name) || len(hookSourceOperands(cmd.Words, name)) == 0 {
		return false
	}

	for _, r := range cmd.Redirects {
		if !hookDiscardedOutput(r) {
			return false
		}
	}

	root := pluginRootParameters[w.scope.Host]
	for _, assignment := range cmd.Assignments {
		if !hookOrdinaryVariable(assignment.Name, root) {
			return false
		}
	}

	// Prefix assignments affect the launched process. Its further reads of
	// those variables are unknown to the trace, while the caller keeps its
	// previous bindings.
	w.resolveCommand(e, view, cmd, name, state, chain)

	return true
}

// An exec with no program changes the current shell's file descriptors.
// Accept only null output and a subsequent copy of that descriptor.
func hookDiscardStreams(cmd *shellsyntax.Command, state hookSourceState) bool {
	if state.lookupUnknown || state.hasFunction(builtinExec) || len(cmd.Assignments) != 0 || len(cmd.Words) != 1 ||
		len(cmd.Redirects) == 0 || len(cmd.Redirects) > 2 {
		return false
	}

	name, _ := cmd.Words[0].Literal()
	if name != builtinExec {
		return false
	}

	first := cmd.Redirects[0]
	if first.Op != shellsyntax.RedirectOutput || !hookDiscardedOutput(first) {
		return false
	}

	if len(cmd.Redirects) == 1 {
		return true
	}

	second := cmd.Redirects[1]
	if second.Op != shellsyntax.RedirectDuplicateOutput || !hookDiscardedOutput(second) {
		return false
	}

	target, _ := second.Target.Literal()

	return target == first.FD || first.FD == "" && target == shellsyntax.StdoutFD
}

// Follow an explicit captured path even when stdout is a data file. The
// executable is a separate process and cannot rebind the caller's variables.
func (w *hookSourceWalk) traceLocalProgram(e *File, view source.View, cmd *shellsyntax.Command, state *hookSourceState, chain []report.SourceRef) bool {
	if state.lookupUnknown || len(cmd.Words) == 0 || len(cmd.Assignments) != 0 || hookCommandWritesDuringExpansion(cmd) {
		return false
	}

	name, _ := cmd.Words[0].Literal()
	if state.hasFunction(name) {
		return false
	}

	launch := *cmd
	if name == "nohup" && len(cmd.Words) > 1 {
		launch.Words = cmd.Words[1:]
	} else if len(cmd.Redirects) == 0 {
		return false
	}

	value, known := w.value(launch.Words[0], *state, false)
	if !known || !hookLocalLaunchPath(value, state.cwd) || hookEnvironmentOutput(cmd.Redirects) != nil {
		return false
	}

	fileOutput := false

	for _, r := range cmd.Redirects {
		if hookDiscardedOutput(r) {
			continue
		}

		if fileOutput || !hookGroupFileOutput(r) || hookWordHasSubstitution(r.Target) {
			return false
		}

		// Redirections are opened before the program is launched.
		if output, resolved := w.value(r.Target, *state, false); resolved && path.Clean(output) == path.Clean(value) {
			return false
		}

		fileOutput = true
	}

	if !fileOutput && name != "nohup" {
		return false
	}

	w.resolveCommand(e, view, &launch, "", *state, chain)

	if fileOutput {
		state.forgetFileBindings()
	}

	return true
}

func hookFileMetadataCommand(cmd *shellsyntax.Command, name string) bool {
	if hookCommandWritesDuringExpansion(cmd) || slices.ContainsFunc(cmd.Redirects, func(r *shellsyntax.Redirect) bool { return !hookDiscardedOutput(r) }) {
		return false
	}

	for _, word := range cmd.Words[1:] {
		if !hookSingleBracketWord(word) {
			return false
		}

		if name == "find" {
			arg, literal := word.Literal()
			if !literal && !word.Quoted {
				return false
			}

			switch arg {
			case "-exec", "-execdir", "-ok", "-okdir":
				return false
			}
		}
	}

	return true
}

// An optional directory may default to a path relative to the script.
// Follow only that alternative and retain a gap for a host override.
func (w *hookSourceWalk) bindDefaultDirectory(e *File, view source.View, cmd *shellsyntax.Command, state *hookSourceState) bool {
	if state.lookupUnknown || state.rootUnknown || len(cmd.Assignments) != 1 || cmd.Declaration != "" || len(cmd.Words)+len(cmd.Redirects) != 0 {
		return false
	}

	a := cmd.Assignments[0]
	if a.Value == nil || a.Value.Writes || len(a.Value.Parts) != 1 || !hookLocalVariable(a.Name, pluginRootParameters[w.scope.Host]) || state.readonly[a.Name] {
		return false
	}

	part := a.Value.Parts[0]
	if !part.DefaultIfUnset || !hookVariableName(part.Text) || !hookLocalVariable(part.Text, pluginRootParameters[w.scope.Host]) || part.Operand == nil || len(part.Operand.Parts) != 2 {
		return false
	}

	first, last := part.Operand.Parts[0], part.Operand.Parts[1]
	if first.Kind != shellsyntax.PartSubstitution || first.Tree == nil || last.Kind != shellsyntax.PartLiteral || !strings.HasPrefix(last.Text, "/") {
		return false
	}

	if _, known := state.parameter(part.Text); known {
		return false
	}

	base, ok := w.hookDirname(first.Tree, *state)
	if !ok {
		return false
	}

	dir, ok := w.capturedHookDirectory(base + last.Text)
	if !ok {
		return false
	}

	w.commandGap(e, view, cmd.Span, "hook_source_dynamic", "A host override can replace the script-relative default directory.")
	state.bindValue(a.Name, path.Join(pluginRootValue, dir), true)

	return true
}
