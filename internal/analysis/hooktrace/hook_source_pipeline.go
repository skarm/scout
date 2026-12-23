package hooktrace

import (
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/analysis/languages/shell"
	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

// A nonblocking flock guard can skip a subshell body. Opening a dedicated
// append-only lock descriptor leaves the shell's standard streams intact.
const (
	minHookAuxiliaryFD = 3
	maxHookAuxiliaryFD = 1023
)

func hookAppendLockSubshell(cmd *shellsyntax.Command, state hookSourceState) bool {
	if state.lookupUnknown || state.hasFunction("flock") || len(cmd.Redirects) != 1 || len(cmd.Subshell.Statements) < 2 {
		return false
	}

	redirect := cmd.Redirects[0]
	fd, err := strconv.Atoi(redirect.FD)

	if redirect.Op != shellsyntax.RedirectAppend || err != nil || fd < minHookAuxiliaryFD || fd > maxHookAuxiliaryFD || redirect.Target == nil ||
		!redirect.Target.Quoted || !hookFixedArgument(redirect.Target) || len(redirect.Target.Parts) != 1 {
		return false
	}

	part := redirect.Target.Parts[0]
	if part.Kind != shellsyntax.PartLiteral && (part.Kind != shellsyntax.PartParameter || !part.PlainParameter || !hookVariableName(part.Text)) {
		return false
	}

	probe, skip := cmd.Subshell.Statements[0], cmd.Subshell.Statements[1]
	if probe.Next != shellsyntax.OrElse || probe.Negated || probe.Background || len(probe.Commands) != 1 || !hookLockExit(skip, state) {
		return false
	}

	setup := probe.Commands[0]
	if len(setup.Words) != 3 || len(setup.Assignments) != 0 || len(setup.Redirects) != 0 {
		return false
	}

	name, _ := setup.Words[0].Literal()
	mode, _ := setup.Words[1].Literal()
	operand, _ := setup.Words[2].Literal()

	return name == "flock" && mode == "-n" && operand == redirect.FD
}

func hookLockExit(stmt *shellsyntax.Statement, state hookSourceState) bool {
	if stmt.Negated || stmt.Background || state.hasFunction("exit") {
		return false
	}

	cmd, simple := SimpleShellCommand(&shellsyntax.File{Statements: []*shellsyntax.Statement{stmt}})
	if !simple || len(cmd.Words) != 2 {
		return false
	}

	name, _ := cmd.Words[0].Literal()
	code, _ := cmd.Words[1].Literal()

	return name == "exit" && code == "0"
}

// traceForkedStatement keeps normal pipeline stages and background jobs in
// isolated shell scopes. The final foreground stage may run in the caller
// under Bash lastpipe, so it contributes a second possible continuation.
func (w *hookSourceWalk) traceForkedStatement(e *File, view source.View, stmt *shellsyntax.Statement, state *hookSourceState, chain []report.SourceRef, entrypoint bool) bool {
	background := stmt.Background || stmt.Next == shellsyntax.Background
	if !background && len(stmt.Commands) < 2 {
		return false
	}

	for i, cmd := range stmt.Commands {
		if !w.trace.work.Spend(1) {
			*state = state.opaque()
			break
		}

		if i > 0 && hookPipedShellInput(stmt.Commands[i-1], cmd, *state) {
			w.recordHookCommandText(e, view, cmd.Span, false)
		}

		if !state.lookupUnknown && hookPipelineStage(cmd, *state) {
			w.traceSubstitutions(e, view, cmd, *state, chain)
			continue
		}

		stage := &shellsyntax.Statement{Span: cmd.Span, Commands: []*shellsyntax.Command{cmd}}
		child := state.child()

		lastInCaller := !background && i == len(stmt.Commands)-1
		if lastInCaller {
			child = state.clone()
		}

		child.hookOutput = false
		w.statement(e, view, stage, chain, entrypoint, &child)

		if lastInCaller {
			child.hookOutput = state.hookOutput
			*state = state.join(child)
		}
	}

	return true
}

func (w *hookSourceWalk) traceBackgroundList(e *File, view source.View, stmts []*shellsyntax.Statement, state hookSourceState, chain []report.SourceRef, entrypoint bool) {
	isolated := make([]*shellsyntax.Statement, 0, len(stmts))
	for _, original := range stmts {
		stmt := *original
		stmt.Background = false

		if stmt.Next == shellsyntax.Background {
			stmt.Next = ""
		}

		isolated = append(isolated, &stmt)
	}

	child := state.child()
	child.hookOutput = false
	w.commands(e, view, &shellsyntax.File{Statements: isolated}, child, chain, entrypoint)
}

func (w *hookSourceWalk) traceRedirectedGroup(e *File, view source.View, cmd *shellsyntax.Command, state *hookSourceState, chain []report.SourceRef, entrypoint bool) bool {
	if (cmd.Group == nil && cmd.Case == nil && !cmd.ExclusiveBranches) || len(cmd.Redirects) == 0 ||
		len(cmd.Words) != 0 || len(cmd.Assignments) != 0 || len(cmd.Invalidates) != 0 {
		return false
	}

	localOutput := false

	for _, redirect := range cmd.Redirects {
		if hookDiscardedOutput(redirect) || hookStdinRedirect(redirect) {
			continue
		}

		if cmd.Case != nil || !hookGroupFileOutput(redirect) {
			return false
		}

		if state.locals != nil {
			if cmd.Group == nil || cmd.FunctionRedirect || len(cmd.Redirects) != 1 || redirect.FD != "" || redirect.Op != shellsyntax.RedirectOutput ||
				hookWordHasSubstitution(redirect.Target) || hookEnvironmentOutput(cmd.Redirects) != nil {
				return false
			}

			localOutput = true
		}
	}

	// The group runs only after its redirects succeed. Analyze the original
	// group and merge with the state in which the redirect failed.
	inner := *cmd
	inner.Redirects = nil
	body := &shellsyntax.Statement{Span: cmd.Span, Commands: []*shellsyntax.Command{&inner}}
	success := state.clone()
	success.hookOutput = state.hookOutput && hookKeepsOutput(cmd.Redirects)

	if localOutput {
		success.forgetFileBindings()
	}

	w.command(e, view, body, chain, entrypoint, &success)
	success.hookOutput = state.hookOutput
	*state = state.join(success)

	return true
}

func hookGroupFileOutput(r *shellsyntax.Redirect) bool {
	// These redirects can fail or write a file but cannot assign a shell
	// variable or change command lookup. Substitutions are traced by command.
	return (r.Op == shellsyntax.RedirectOutput || r.Op == shellsyntax.RedirectAppend) && (r.FD == "" || r.FD == shellsyntax.StdoutFD || r.FD == shellsyntax.StderrFD) &&
		hookSingleBracketWord(r.Target)
}

// An explicit -s selects stdin as the script even when positional
// arguments follow --. Require the original pipe on both ends.
func hookPipedShellInput(producer, cmd *shellsyntax.Command, state hookSourceState) bool {
	if state.lookupUnknown || len(cmd.Words) < 2 || len(cmd.Assignments) != 0 || len(cmd.Redirects) != 0 ||
		len(producer.Words) == 0 || !hookKeepsOutput(producer.Redirects) {
		return false
	}

	from, literal := producer.Words[0].Literal()
	if !literal || state.hasFunction(from) || !hookScriptProducer(from, producer.Words[1:]) {
		return false
	}

	name, _ := cmd.Words[0].Literal()
	option, _ := cmd.Words[1].Literal()

	if !IsShellInterpreter(name) || state.hasFunction(name) || option != "-s" {
		return false
	}

	if len(cmd.Words) == 2 {
		return true
	}

	end, _ := cmd.Words[2].Literal()

	return end == "--"
}

func hookScriptProducer(name string, args []*shellsyntax.Word) bool {
	switch name {
	case builtinPrintf:
		if len(args) == 0 {
			return false
		}

		format, known := args[0].Literal()
		if !known || strings.TrimSpace(format) == "" || strings.HasPrefix(format, "-") {
			return false
		}

		if format != "%s" && format != `%s\n` {
			return true
		}

		args = args[1:]
	case builtinEcho:
	case "cat":
		for _, arg := range args {
			if value, known := arg.Literal(); !known || value != "--" && value != "/dev/null" && value != "" {
				return true
			}
		}

		return false
	case "curl":
		return shell.CurlWritesStdout(args)
	default:
		return false
	}

	for _, arg := range args {
		value, known := arg.Literal()
		if !known || strings.TrimSpace(value) != "" && (name != builtinEcho || value != "-n") {
			return true
		}
	}

	return false
}

func hookDisownLastJob(cmd *shellsyntax.Command, state hookSourceState) bool {
	if !state.explicitBash || state.lookupUnknown || state.hasFunction("disown") ||
		len(cmd.Words) != 2 || len(cmd.Words[1].Parts) != 1 || len(cmd.Assignments) != 0 {
		return false
	}

	name, _ := cmd.Words[0].Literal()

	part := cmd.Words[1].Parts[0]
	if name != "disown" || !part.PlainParameter || part.Text != "!" {
		return false
	}

	return len(cmd.Redirects) == 0 || len(cmd.Redirects) == 1 && hookDiscardedOutput(cmd.Redirects[0])
}

// DownloadHandler identifies a fully captured inline launcher. The downstream
// interpreter reads stdin and does not name a local handler file.
func DownloadHandler(tree *shellsyntax.File) bool {
	if tree == nil || tree.OmittedExecution || len(tree.Statements) != 1 {
		return false
	}

	s := tree.Statements[0]
	if s.Negated || s.Background || len(s.Commands) != 2 || len(s.Pipes) != 1 || s.Pipes[0] != shellsyntax.Pipe {
		return false
	}

	fetch, run := s.Commands[0], s.Commands[1]
	if len(fetch.Assignments)+len(fetch.Redirects)+len(run.Assignments)+len(run.Redirects) != 0 || len(run.Words) != 1 {
		return false
	}

	name, _ := run.Words[0].Literal()

	return IsShellInterpreter(name) && shell.LiteralDownload(fetch.Words)
}
