package shell

import (
	"context"
	"errors"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/languages/literals"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/markdown"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

const (
	maxActiveShellFunctions  = 16
	maxShellInvocationLayers = 4
	MaxShellOperations       = 65536
	MaxShellBindings         = 256
	MaxShellTraceSteps       = 6
)

//nolint:gochecknoglobals // Read-only rule and command classification tables are shared by scans.
var (
	shellConditionalLinks = map[string]bool{"&&": true, "||": true}
	shellBranchLinks      = map[string]bool{"&&": true, "||": true, "&": true}
)

//nolint:gochecknoglobals // Read-only rule and command classification tables are shared by scans.
var shellRedirects = map[string]shellRedirectSpec{
	"<":   {kind: shellReadFile, fd: "0", input: true},
	"<>":  {kind: shellReadFile, fd: "0", input: true},
	"<<<": {kind: shellHereString, fd: "0", input: true},
	"<<":  {kind: shellHereDocument, fd: "0", input: true},
	"<<-": {
		kind:  shellHereDocument,
		fd:    "0",
		input: true,
	},
	"<&": {kind: shellDuplicateInput, fd: "0", input: true},
	">":  {kind: shellWrite, fd: "1", output: true},
	">>": {kind: shellWrite, fd: "1", output: true},
	">|": {
		kind:   shellWrite,
		fd:     "1",
		output: true,
	},
	">&": {
		kind:   shellWrite,
		fd:     "1",
		output: true,
	},
	"&>":  {kind: shellWrite, anyFD: true, output: true},
	"&>>": {kind: shellWrite, anyFD: true, output: true},
}

//nolint:gochecknoglobals // Read-only rule and command classification tables are shared by scans.
var shellWrappers = map[string]bool{"command": true, "env": true, "sudo": true}

//nolint:gochecknoglobals // Read-only language and command classification shared by scans.
var sudoFlagKinds = map[string]string{"--": "end", "-u": "value", "-g": "value", "-E": "flag", "-n": "flag"}

//nolint:gochecknoglobals // Read-only rule and command classification tables are shared by scans.
var shellExecutionLongFlags = map[string]bool{"--noprofile": true, "--norc": true}

type shellCheck struct {
	kind  string
	facts check.LanguageFacts
}

type shellOrigin struct {
	source source.Span
	via    []source.Span
}
type shellValue struct {
	text                 string
	prefix               byte // First constant byte before an unresolved word part, for DNS option roles.
	known                bool
	output               bool // The command may contribute stdout to a substitution.
	authHeader           bool // A single quoted authorization header with a direct credential parameter.
	fixedInput           bool // A complete inline literal supplied to stdin, not a guessed environment value.
	credential, download *shellOrigin
}
type shellState struct {
	vars            map[string]shellValue
	functions       map[string]*shellsyntax.File
	files           map[string]*shellOrigin
	cwd             string
	functionsShared bool
	ambient         bool
	mayWrite        bool
}

type shellWalk struct {
	ctx                context.Context
	view               source.View
	kind               string
	limit, operations  int
	result             result
	err                error
	gap                error
	activeFunctions    map[*shellsyntax.File]bool
	outputs            map[string]*check.Facts
	observeNetwork     func(string, source.Span)
	observeSecret      func(source.Span)
	observeDNS         func(string, source.Span, *shellOrigin)
	observeCapability  func(string, source.Span)
	directCommand      func([]string, source.Span, int)
	directWrite        func(string, source.Span, int)
	directStart        int
	direct             map[*shellsyntax.Command]bool
	commandTextPending bool
	hookShell          bool
	fenced             bool
}

type shellRedirectKind uint8

const (
	shellReadFile shellRedirectKind = iota + 1
	shellHereString
	shellHereDocument
	shellDuplicateInput
	shellWrite
)

type shellRedirectSpec struct {
	fd            string
	kind          shellRedirectKind
	anyFD         bool
	input, output bool
}

type shellExecutionToken uint8

const (
	shellExecutionInvalid shellExecutionToken = iota
	shellExecutionEnd
	shellExecutionSkip
	shellExecutionShort
	shellExecutionOperand
)

type shellExecutionState struct{ stdin, noexec bool }

// cat reads stdin only with no file operands or an explicit "-". File operands
// replace, rather than preserve, the incoming pipeline's data.
type catArgumentKind uint8

const (
	catOperand catArgumentKind = iota
	catEndOptions
	catFlags
	catInvalid
)

func newShellState() *shellState {
	return &shellState{
		vars:      map[string]shellValue{},
		functions: map[string]*shellsyntax.File{},
		ambient:   true,
		files:     map[string]*shellOrigin{},
		cwd:       ".",
	}
}

func (a shellCheck) Rule() report.Rule {
	r := report.Rule{
		ID: a.kind, Version: "5", Method: "shell-subset-ast", Severity: report.Medium,
		Limitation: "Bounded native shell subset, not full POSIX/Bash. Command names are syntactic candidates, not resolved executables. Selected straight-line assignments/stdio and constant words only; no general control flow, functions, aliases, field splitting or external-file semantics. Selected ~/ paths use symbolic HOME or an in-script constant, never the scanner's environment. A flow is not proof of execution or malicious intent.",
	}
	switch a.kind {
	case ruleSH001:
		r.Title, r.Category, r.Severity = "Downloaded bytes reach an execution input or file", report.CategoryRemoteExecution, report.High
		r.Version = "6"
		r.Limitation += " Selected constant file paths retain conservative may-flow provenance through downloads, redirections and script execution; filesystem state, executable resolution and runtime success are unverified."
	case ruleSH002:
		r.Version = "6"
		r.Limitation += " A direct token parameter in a standard authorization header in a fenced HTTPS example is medium severity. This does not verify destination ownership or grant trust."
		r.Title, r.Category, r.Severity = "Sensitive data reaches a supported curl request argument", report.CategoryCredentialEgress, report.High
	case ruleSH003:
		r.Title, r.Category = "Shell evaluates text or sources a file", report.CategoryDynamicExecution
		r.Version = "8"
		r.Limitation += " A literal hook trap action is deferred shell text. Its registration does not establish that the event occurred."
	case ruleSH004:
		r.Title, r.Category = "Shell command reads a sensitive credential path", report.CategoryCredentialAccess
	}

	r.Description = r.Title

	return r
}

func (a shellCheck) AppliesTo(f document.File) bool {
	if a.kind == ruleSH003 && len(f.TracedShellCommands()) > 0 {
		return true
	}

	for _, u := range f.Units() {
		if a.kind == ruleSH003 && u.HookCommandText {
			return true
		}

		if t, ok := u.Tree.(parse.ShellTree); ok && executionShellTree(u, t) != nil {
			return true
		}
	}

	return false
}

func (a shellCheck) Find(ctx context.Context, f document.File, limit int) (result, error) {
	if ctx == nil {
		return result{}, errors.New("nil shell analysis context")
	}

	if err := ctx.Err(); err != nil {
		return result{}, err
	}

	if a.facts != nil {
		return a.facts.Result(f, a.kind, limit)
	}

	walk := shellWalk{ctx: ctx, kind: a.kind, limit: limit}

	walk.units(f.Units())
	walk.tracedCommands(f)

	return walk.result, walk.resultError()
}

func (a *shellWalk) resultError() error {
	if err := a.ctx.Err(); err != nil || a.gap != nil {
		return errors.Join(a.err, a.gap, err)
	}

	return a.err
}

func (a shellCheck) WithLanguageFacts(facts check.LanguageFacts) analyzer {
	a.facts = facts
	return a
}

func (a *shellWalk) cloneState(s *shellState) *shellState {
	// Most scopes only read function definitions. Charge for copying them
	// only when a scope actually changes its inherited table.
	if !a.charge(1 + len(s.vars)) {
		return nil
	}

	vars := make(map[string]shellValue, len(s.vars))
	maps.Copy(vars, s.vars)

	s.functionsShared = true

	return &shellState{
		vars:            vars,
		functions:       s.functions,
		functionsShared: true,
		ambient:         s.ambient,
		files:           s.files,
		mayWrite:        true,
		cwd:             s.cwd,
	}
}
func (s *shellState) barrier() { clear(s.vars); s.ambient = false }

func (s *shellState) parameter(part shellsyntax.Part) shellValue {
	x, ok := s.vars[part.Text]
	if !ok {
		if part.Text == "HOME" && s.ambient {
			x = shellValue{text: "$HOME", known: true}
		} // symbolic, not a host lookup

		if literals.SensitiveName(part.Text) && s.ambient {
			x.credential = &shellOrigin{source: part.Span}
		}
	}

	return x
}

func (v *shellValue) appendPart(x shellValue) {
	if v.known && !x.known {
		v.prefix = x.prefix
		if v.text != "" {
			v.prefix = v.text[0]
		}
	}

	*v = mergeShellValue(*v, x)
	if !x.known || len(x.text) > literals.MaxStaticStringBytes-len(v.text) {
		v.known = false
	} else if v.known {
		v.text += x.text
	}
}

func (a *shellWalk) units(units []document.Unit) {
	for _, u := range units {
		t, ok := u.Tree.(parse.ShellTree)
		if !ok && !u.HookCommandText {
			continue
		}

		a.unit(u, executionShellTree(u, t))

		if a.err != nil || a.result.Truncated {
			break
		}
	}
}

func (a *shellWalk) unit(unit document.Unit, tree *shellsyntax.File) {
	a.view = unit.View
	a.fenced = unit.Origin == markdown.FencedCode && !unit.HookSource
	a.commandTextPending = unit.HookCommandText
	a.hookShell = unit.HookSource || unit.Origin == document.OriginHookShell
	a.indexDirectCommands(unit, tree)
	a.list(tree, newShellState())

	if a.commandTextPending {
		a.commandTextPending = false
		a.emit(ruleSH003, source.Span{End: len(unit.View.Text())}, nil, check.ShellCommandText)
	}
}

func (a *shellWalk) step() bool { return a.charge(1) }

func (a *shellWalk) charge(units int) bool {
	if a.err != nil || a.result.Truncated {
		return false
	}

	if err := a.ctx.Err(); err != nil {
		a.err = err
		return false
	}

	a.operations += units
	if units < 0 || a.operations > MaxShellOperations {
		a.err = check.ErrOperationLimit
		return false
	}

	a.err = check.Consume(a.ctx, uint64(units))

	return a.err == nil
}

func (a *shellWalk) emit(kind string, s source.Span, origin *shellOrigin, signals ...string) {
	a.emitSeverity(kind, s, origin, "", signals...)
}

func (a *shellWalk) emitSeverity(kind string, s source.Span, origin *shellOrigin, severity report.Severity, signals ...string) {
	if !a.beginEmission(kind) {
		return
	}

	if kind == ruleSH003 && a.commandTextPending && s.Start == 0 && s.End == len(a.view.Text()) {
		a.commandTextPending = false

		if !slices.Contains(signals, check.ShellCommandText) {
			signals = append(signals, check.ShellCommandText)
		}
	}

	m, err := a.view.Original(s)
	if err != nil {
		a.err = errors.New("shell source mapping failed")
		return
	}

	match := match{Start: m.Start, End: m.End, Severity: severity, ContextSignals: signals}

	if origin != nil {
		match.Trace, err = a.sourceTrace(origin, s)
		if err != nil {
			a.err = err
			return
		}
	}

	a.record(kind, match)
}

func (a *shellWalk) tracedCommands(doc document.File) {
	for _, command := range doc.TracedShellCommands() {
		if !a.beginEmission(ruleSH003) {
			return
		}

		signals := []string{check.ShellCommandText}
		if command.HostUpdatedInput {
			signals = append(signals, check.ShellHostUpdatedInput)
		}

		a.record(ruleSH003, match{Start: command.Span.Start, End: command.Span.End, ContextSignals: signals})
	}
}

func (a *shellWalk) record(kind string, match match) {
	if a.outputs != nil {
		a.outputs[kind].Add(match)
		return
	}

	a.result.Matches = append(a.result.Matches, match)
}

func (a *shellWalk) beginEmission(kind string) bool {
	output := a.outputs[kind]
	if a.outputs != nil {
		if output == nil {
			return false
		}
	} else if kind != a.kind {
		return false
	}

	if !a.step() {
		return false
	}

	if output != nil {
		return !output.Done()
	}

	if len(a.result.Matches) >= a.limit {
		a.result.Truncated = true
		return false
	}

	return true
}

func (a *shellWalk) sourceTrace(origin *shellOrigin, s source.Span) ([]trace, error) {
	var out []trace

	spans := append([]source.Span{origin.source}, origin.via...)

	spans = append(spans, s)
	for i, span := range spans {
		x, e := a.view.Original(span)
		if e != nil {
			return nil, errors.New("shell trace mapping failed")
		}

		role := "transform"
		if i == 0 {
			role = "source"
		} else if i == len(spans)-1 {
			role = "sink"
		}

		out = append(out, trace{Role: role, Start: x.Start, End: x.End})
	}

	return out, nil
}

func (a *shellWalk) via(o *shellOrigin, s source.Span) *shellOrigin {
	if o == nil {
		return nil
	}

	if len(o.via) >= MaxShellTraceSteps {
		a.err = errors.New("shell trace budget exceeded")
		return nil
	}

	n := &shellOrigin{source: o.source, via: append([]source.Span(nil), o.via...)}
	if s.End > s.Start {
		n.via = append(n.via, s)
	}

	return n
}

func (a *shellWalk) word(w *shellsyntax.Word, s *shellState) shellValue {
	if w == nil || !a.step() {
		return shellValue{}
	}

	if value, ok := a.homePath(w, s); ok {
		return value
	}

	v := shellValue{known: !w.Expands}
	for _, part := range w.Parts {
		if !a.step() {
			return v
		}

		x := a.wordPart(part, s)
		if x.credential != nil && a.observeSecret != nil {
			a.observeSecret(x.credential.source)
		}

		v.appendPart(x)
	}

	v.authHeader = directAuthHeader(w, v.credential)
	if !v.known {
		v.text = ""
	}

	return v
}

func (a *shellWalk) wordPart(part shellsyntax.Part, s *shellState) shellValue {
	x := shellValue{known: true}

	switch part.Kind {
	case shellsyntax.PartLiteral:
		x.text = part.Text
	case shellsyntax.PartParameter, shellsyntax.PartParameterDefaultDot:
		x = s.parameter(part)
		if part.Kind == shellsyntax.PartParameterDefaultDot && x.known && x.text == "" {
			x.text = "."
		}
	case shellsyntax.PartParameterReplaceAll, shellsyntax.PartParameterScriptDir:
		x = s.parameter(part)
		x.known = false
	case shellsyntax.PartSubstitution:
		x = a.list(part.Tree, a.cloneState(s))
		x.known = false
	case shellsyntax.PartProcessSubstitution:
		a.list(part.Tree, a.cloneState(s))

		x.known = false
	case shellsyntax.PartArithmetic:
		for _, operand := range part.ArithmeticOperands {
			nested := a.cloneState(s)
			if nested == nil {
				break
			}

			a.word(operand, nested)
		}

		x.known = false
	case shellsyntax.PartParameterValue:
		a.word(part.Operand, a.cloneState(s))

		x.known = false
	default:
		x.known = false
	}
	// Unquoted known expansions can split/glob into multiple arguments.
	// Do not reinterpret a value such as "echo /bin/curl" as one executable.
	if part.Kind != shellsyntax.PartLiteral && !part.Quoted && x.known && strings.ContainsAny(x.text, " \t\n*?[") {
		x.known = false
	}

	return x
}

func (a *shellWalk) bind(s *shellState, b shellsyntax.Assignment) {
	if !a.step() {
		return
	}

	v := a.word(b.Value, s)
	v.credential = a.via(v.credential, b.Span)

	v.download = a.via(v.download, b.Span)
	if _, ok := s.vars[b.Name]; !ok && len(s.vars) >= MaxShellBindings {
		a.err = errors.New("shell binding budget exceeded")
		return
	}

	s.vars[b.Name] = v
}

func (a *shellWalk) list(f *shellsyntax.File, s *shellState) shellValue {
	return a.listInput(f, s, shellValue{})
}

func (a *shellWalk) listInput(f *shellsyntax.File, s *shellState, incoming shellValue) shellValue {
	var out shellValue
	if f == nil || s == nil {
		return out
	}

	conditional := false

	for i, st := range f.Statements {
		if !a.step() {
			break
		}

		branch := conditional || shellBranchLinks[st.Next]
		if a.hookShell && !branch && i+3 < len(f.Statements) {
			a.optionalTimeoutCommand(f.Statements[i:i+4], s)
		}

		previousMayWrite := s.mayWrite
		if branch {
			s.mayWrite = true
			s.barrier()
		}

		input := a.pipeline(st, s, incoming)

		prefix := out.prefix
		if !out.output && input.output && !branch {
			prefix = input.prefix
		}

		out = mergeShellValue(out, input)
		out.prefix = prefix

		if branch {
			s.barrier()
		}

		conditional = shellConditionalLinks[st.Next]
		s.mayWrite = previousMayWrite
	}

	return out
}

func (a *shellWalk) pipeline(st *shellsyntax.Statement, s *shellState, incoming shellValue) shellValue {
	input := incoming

	for _, cmd := range st.Commands {
		state := s
		if len(st.Commands) > 1 || st.Next == shellsyntax.Background {
			state = a.cloneState(s)
			if state == nil {
				return input
			}
		}

		input = a.command(cmd, state, input)
	}

	return input
}

func (a *shellWalk) command(c *shellsyntax.Command, s *shellState, input shellValue) shellValue {
	if !a.step() {
		return shellValue{}
	}

	for _, operand := range c.ExpansionWords {
		a.word(operand, s)
	}

	if c.FunctionName != "" {
		if s.functionsShared {
			if !a.charge(len(s.functions)) {
				return shellValue{}
			}

			s.functions = maps.Clone(s.functions)
			s.functionsShared = false
		}

		s.functions[c.FunctionName] = c.FunctionBody
		a.function(c.FunctionBody, a.cloneState(s), shellValue{})

		return shellValue{}
	}

	if c.Group != nil || len(c.Alternatives) > 0 {
		return a.compoundCommand(c, s, input)
	}

	if len(c.Words) == 0 && c.Subshell == nil {
		for _, b := range c.Assignments {
			a.bind(s, b)
		}

		a.redirects(c, s, input)

		return shellValue{}
	}

	return a.simpleCommand(c, s, input)
}

func (a *shellWalk) compoundCommand(c *shellsyntax.Command, s *shellState, input shellValue) shellValue {
	input, redirected, destination := a.redirects(c, s, input)

	out := shellValue{}
	if c.Group != nil {
		out = a.listInput(c.Group, s, input)
	} else {
		a.list(c.Prelude, s)

		for _, branch := range c.Alternatives {
			nested := a.cloneState(s)
			if nested == nil {
				break
			}

			out = mergeShellValue(out, a.listInput(branch, nested, input))
		}

		s.barrier()
	}

	a.writeRedirected(s, destination, out)

	if redirected {
		return shellValue{}
	}

	return out
}

func (a *shellWalk) simpleCommand(c *shellsyntax.Command, s *shellState, input shellValue) shellValue {
	// Prefix assignments do not change parameter expansion of the command's
	// argument words: TOKEN=x curl --data "$TOKEN" uses the previous TOKEN.
	for _, b := range c.Assignments {
		a.word(b.Value, s)
	}

	values := make([]shellValue, len(c.Words))
	for i, w := range c.Words {
		values[i] = a.word(w, s)
	}

	input, outputRedirect, destination := a.redirects(c, s, input)
	if c.Subshell != nil {
		out := a.listInput(c.Subshell, a.cloneState(s), input)
		a.writeRedirected(s, destination, out)

		if outputRedirect {
			return shellValue{}
		}

		return out
	}

	name, args, ok := shellInvocation(values)
	if !ok {
		s.barrier()
		return shellValue{}
	}

	var out shellValue

	if body := s.functions[name]; body != nil {
		out = a.function(body, s, input)
	} else {
		a.commandCapabilities(c, name, args, input)

		// The token immediately before args is the selected executable,
		// even when wrapper operands have the same basename.
		head := values[len(values)-len(args)-1]

		out = a.invokeCommand(c, s, input, head, args)
		if name != "true" && name != "false" && name != ":" && name != "printf" {
			out.output = true
		}
	}

	a.writeRedirected(s, destination, out)

	if outputRedirect {
		return shellValue{}
	}

	return out
}

func (a *shellWalk) invokeCommand(c *shellsyntax.Command, s *shellState, input, head shellValue, args []shellValue) shellValue {
	name := path.Base(head.text)

	var out shellValue

	switch name {
	case "dig", "host", "nslookup":
		a.dnsCommand(c, name, args)
	case "curl":
		request := curlArguments(args)
		a.curlCapabilities(request, c.Span)

		if a.observeNetwork != nil {
			observed := false

			for _, v := range request.destinations {
				if v.known && httpURL(v.text) {
					a.observeNetwork(v.text, c.Span)

					observed = true
				}
			}

			if !observed && (!request.valid || request.urls > 0) {
				a.observeNetwork("", c.Span)
			}
		}

		if request.valid && request.remote && request.urls == 1 && len(request.outputs) == 1 {
			a.writeFile(s, request.outputs[0], &shellOrigin{source: c.Span})
		}

		return a.curlCommand(c, input, args)
	case "wget":
		a.observeWget(c, args)

		if target, ok := wgetFile(args); ok {
			a.writeFile(s, shellValue{text: target, known: true}, &shellOrigin{source: c.Span})
			a.fileCapability(">", shellValue{text: target, known: true}, c.Span)
		}

		if wgetStdout(args) {
			out.download = &shellOrigin{source: c.Span}
		}
	case "cat":
		return a.catCommand(c, s, input, args)
	case "echo":
		out = mergeShellValues(args)
		if len(args) == 1 {
			out.prefix = shellValuePrefix(args[0])
		}
	case "printf":
		out = printfShellOutput(args)
	case "base64":
		if base64Stdin(args) {
			out = input
			out.known, out.text, out.prefix = false, "", 0
		} else {
			a.gap = errors.New("shell base64 arguments are unresolved")
		}
	case "chmod":
		// Permissions do not change the file's downloaded bytes.
	case "cd":
		a.changeDirectory(s, args)
	case "cp", "mv":
		a.copyFile(s, args, name == "mv")

	default:
		a.fileExecution(c, s, name, head, args)
		a.executionCommand(c, s, input, name, args)
	}

	return out
}

func base64Stdin(args []shellValue) bool {
	for i := 0; i < len(args); i++ {
		if !args[i].known {
			return false
		}

		switch args[i].text {
		case "-d", "-D", "--decode", "-w0", "--wrap=0":
		case "-w":
			i++
			if i >= len(args) || !args[i].known || args[i].text != "0" {
				return false
			}
		default:
			return false
		}
	}

	return true
}

func printfShellOutput(args []shellValue) shellValue {
	if len(args) > 0 && args[0].known && args[0].text == "--" {
		args = args[1:]
	}

	if len(args) > 0 && args[0].known {
		if valid, uses := printfStringFormat(args[0].text); valid {
			out := shellValue{}
			if uses {
				out = mergeShellValues(args[1:])
			}

			out.prefix, out.output = printfOutputPrefix(args[0].text, args[1:])

			return out
		}
	}

	return shellValue{output: true}
}

func shellValuePrefix(value shellValue) byte {
	if value.known && value.text != "" {
		return value.text[0]
	}

	return value.prefix
}

// Called only for validated %s/%% formats. Retain a constant option/server
// prefix through command substitution without guessing the unknown payload.
func printfOutputPrefix(format string, args []shellValue) (byte, bool) {
	index := 0

	for {
		before := index

		for i := 0; i < len(format); i++ {
			if format[i] != '%' {
				return format[i], true
			}

			i++
			if format[i] == '%' {
				return '%', true
			}

			if index < len(args) {
				v := args[index]
				index++

				if !v.known || v.text != "" {
					return shellValuePrefix(v), true
				}
			}
		}

		if index == before || index >= len(args) {
			return 0, false
		}
	}
}

func mergeShellValues(values []shellValue) shellValue {
	var out shellValue
	for _, value := range values {
		out = mergeShellValue(out, value)
	}

	return out
}

func (a *shellWalk) curlCommand(c *shellsyntax.Command, input shellValue, args []shellValue) shellValue {
	var out shellValue

	request := curlArguments(args)
	if request.valid && request.remote {
		a.requestCredentials(c, input, request)

		if request.stdout {
			out.download = &shellOrigin{source: c.Span}
		}
	}

	return out
}

// Findings at the same sink share a source span. Emit the header only if
// no higher-severity flow reaches this request, regardless of option order.
func (a *shellWalk) requestCredentials(c *shellsyntax.Command, input shellValue, request curlRequest) {
	var header *shellOrigin

	other := false

	for _, body := range request.bodies {
		origin := a.curlBody(c, body, input).credential
		if origin == nil {
			continue
		}

		if a.fenced && body.authHeader && request.singleHTTPS() {
			header = origin
			continue
		}

		other = true

		a.emit(ruleSH002, c.Span, origin)
	}

	if header != nil && !other {
		a.emitSeverity(ruleSH002, c.Span, header, report.Medium)
	}
}

func (a *shellWalk) curlBody(c *shellsyntax.Command, body shellBody, input shellValue) shellValue {
	v := body.value
	if body.file && v.known {
		file := v.text
		if body.at {
			file = strings.TrimPrefix(file, "@")
		}

		if file == "-" {
			v = mergeShellValue(v, input)
		} else if literals.SensitivePath(file) {
			v.credential = a.sensitiveFileRead(c.Span)
		}
	}

	return v
}

func (a *shellWalk) catCommand(c *shellsyntax.Command, s *shellState, input shellValue, args []shellValue) shellValue {
	var out shellValue

	files, readsInput, valid := catArguments(args)
	if valid {
		if readsInput {
			out = input
		}

		if len(files) > 0 {
			out.fixedInput = false
		}

		for _, v := range files {
			out.download = mergeShellValue(out, shellValue{download: s.fileOrigin(v)}).download
			if v.known && literals.SensitivePath(v.text) {
				out.credential = a.sensitiveFileRead(c.Span)
			}
		}
	}

	return out
}

func (a *shellWalk) executionCommand(c *shellsyntax.Command, s *shellState, input shellValue, name string, args []shellValue) {
	switch name {
	case "eval":
		a.emit(ruleSH003, c.Span, nil, check.ShellEval)

		for _, v := range args {
			if v.download != nil {
				a.emit(ruleSH001, c.Span, v.download)
			}
		}

		s.barrier()
	case "source", ".":
		a.emit(ruleSH003, c.Span, nil)
		s.barrier()
	case language.ExecutableSh, language.ExecutableBash, language.ExecutableDash, language.ExecutableZsh, language.ExecutableKsh:
		a.interpreterExecution(c, input, args)
	case "exec", "nohup":
		a.execCommandText(c, input, args)
		s.barrier()
	case "npm":
		if a.hookShell && npmRunsScript(args) {
			a.emit(ruleSH003, c.Span, nil, check.ShellCommandText, check.ShellPackageScript)
		}

		s.barrier()
	case "true", "false", ":":
	default:
		a.powerShellCommandText(c, name, args)
		s.barrier() // unknown builtins/functions can mutate shell state
	}
}

func npmRunsScript(args []shellValue) bool {
	if len(args) < 2 || !args[0].known || (args[0].text != "run" && args[0].text != "run-script") {
		return false
	}

	for _, arg := range args[1:] {
		if !arg.known {
			return false
		}

		switch arg.text {
		case "--silent", "-s", "--if-present":
		default:
			// The built-in env command can list environment data instead.
			return arg.text != "" && arg.text != "env" && !strings.HasPrefix(arg.text, "-")
		}
	}

	return false
}

func (a *shellWalk) interpreterExecution(c *shellsyntax.Command, input shellValue, args []shellValue) {
	commandText, _ := shellsyntax.CommandTextIndex(len(args), func(i int) (string, bool) {
		return args[i].text, args[i].known
	}, true)
	if commandText >= 0 {
		if code := args[commandText]; !code.known || strings.TrimSpace(code.text) != "" {
			a.emit(ruleSH003, c.Span, nil, check.ShellCommandText)
		}

		if args[commandText].download != nil {
			a.emit(ruleSH001, c.Span, args[commandText].download)
		}
	}

	_, readsInput := shellExecution(args)
	if readsInput && input.download != nil {
		a.emit(ruleSH001, c.Span, input.download)
	}
}

func (a *shellWalk) execCommandText(c *shellsyntax.Command, input shellValue, argv []shellValue) {
	name, args, ok := shellInvocation(stripShellDoubleDash(argv))
	if !ok {
		return
	}

	switch name {
	case language.ExecutableSh, language.ExecutableBash, language.ExecutableDash, language.ExecutableZsh, language.ExecutableKsh:
		a.interpreterExecution(c, input, args)
	default:
		a.powerShellCommandText(c, name, args)
	}
}

func (a *shellWalk) powerShellCommandText(c *shellsyntax.Command, name string, args []shellValue) {
	if shellsyntax.IsPowerShell(name) && shellsyntax.PowerShellCommandIndex(len(args), func(i int) (string, bool) {
		return args[i].text, args[i].known
	}) >= 0 {
		a.emit(ruleSH003, c.Span, nil, check.ShellCommandText)
	}
}

func (a *shellWalk) function(body *shellsyntax.File, s *shellState, input shellValue) shellValue {
	if s == nil {
		return shellValue{}
	}

	if a.activeFunctions == nil {
		a.activeFunctions = map[*shellsyntax.File]bool{}
	}

	if body == nil || a.activeFunctions[body] || len(a.activeFunctions) >= maxActiveShellFunctions {
		s.barrier()
		return shellValue{}
	}

	a.activeFunctions[body] = true
	defer delete(a.activeFunctions, body)

	return a.listInput(body, s, input)
}

func (a *shellWalk) redirects(c *shellsyntax.Command, s *shellState, input shellValue) (shellValue, bool, shellFileRedirect) {
	if len(c.Redirects) == 0 {
		return input, false, shellFileRedirect{}
	}

	output := false
	fds := make(map[string]shellFileRedirect)

	var inputFile *shellValue

	for _, redirect := range c.Redirects {
		value := a.word(redirect.Target, s)

		a.fileRedirect(redirect, value, s, fds)

		spec := shellRedirects[redirect.Op]
		if spec.kind == shellHereDocument {
			value = a.word(redirect.Body, s)
		}

		switch redirect.Op {
		case shellsyntax.RedirectOutput, shellsyntax.RedirectAppend, shellsyntax.RedirectClobber, shellsyntax.RedirectDuplicateOutput, shellsyntax.RedirectBoth, shellsyntax.RedirectAppendBoth, shellsyntax.RedirectReadWrite:
			a.observeDirectWrite(c, redirect, value)
			a.fileCapability(redirect.Op, value, redirect.Span)
		}

		if !spec.applies(redirect.FD) {
			continue
		}

		if spec.output {
			output = true
		}

		if spec.input {
			inputFile = nil
			input = a.redirectedInput(spec.kind, value, redirect.Span)
			input.fixedInput = a.observeCapability != nil && shellFixedInputRedirect(redirect)

			if spec.kind == shellReadFile {
				inputFile = &value
			}
		}
	}

	// Opening stdin does not snapshot bytes: a later output redirection may
	// truncate the same file before the command reads it.
	if inputFile != nil {
		input.download = s.fileOrigin(*inputFile)
	}

	return input, output, fds["1"]
}

func (a *shellWalk) redirectedInput(kind shellRedirectKind, value shellValue, span source.Span) shellValue {
	switch kind {
	case shellReadFile:
		input := shellValue{}
		if value.known && literals.SensitivePath(value.text) {
			input.credential = a.sensitiveFileRead(span)
		}

		return input
	case shellHereString, shellHereDocument:
		return value
	default:
		return shellValue{}
	}
}

func mergeShellValue(x, y shellValue) shellValue {
	x.output = x.output || y.output
	x.fixedInput = x.fixedInput && y.fixedInput

	if x.credential == nil {
		x.credential = y.credential
	}

	if x.download == nil {
		x.download = y.download
	}

	return x
}

func shellInvocation(values []shellValue) (string, []shellValue, bool) {
	for layers := 0; len(values) > 0 && layers < maxShellInvocationLayers; layers++ {
		if !values[0].known || values[0].text == "" {
			return "", nil, false
		}

		name := path.Base(values[0].text)

		values = values[1:]
		if name == "builtin" {
			return shellBuiltin(values)
		}

		if !shellWrappers[name] {
			return name, values, true
		}

		var valid bool

		values, valid = shellWrapperArguments(name, values)
		if !valid {
			return "", nil, false
		}
	}

	return "", nil, false
}

func stripShellDoubleDash(values []shellValue) []shellValue {
	if len(values) > 0 && values[0].known && values[0].text == "--" {
		return values[1:]
	}

	return values
}

func shellWrapperArguments(name string, values []shellValue) ([]shellValue, bool) {
	if name == "sudo" {
		return sudoArguments(values)
	}

	values = stripShellDoubleDash(values)
	if len(values) == 0 {
		return values, true
	}

	if !values[0].known || strings.HasPrefix(values[0].text, "-") {
		return nil, false
	}

	if name == "env" && strings.Contains(values[0].text, "=") {
		return nil, false
	}

	return values, true
}

func shellBuiltin(v []shellValue) (string, []shellValue, bool) {
	v = stripShellDoubleDash(v)

	if len(v) == 0 || !v[0].known {
		return "", nil, false
	}

	switch v[0].text {
	case "eval", "source", ".", "echo", "printf", "true", "false", ":":
		return v[0].text, v[1:], true
	}

	return "", nil, false
}

func sudoArguments(values []shellValue) ([]shellValue, bool) {
	for len(values) > 0 && values[0].known && strings.HasPrefix(values[0].text, "-") {
		kind := sudoFlagKinds[values[0].text]
		values = values[1:]

		switch kind {
		case "end":
			return values, true
		case "value":
			if _, valid := knownShellOperand(values, 0); !valid {
				return nil, false
			}

			values = values[1:]
		case "flag":
		default:
			return nil, false
		}
	}

	return values, true
}

func shellExecution(args []shellValue) (int, bool) {
	state := shellExecutionState{}

	for i, value := range args {
		switch classifyShellExecution(value) {
		case shellExecutionInvalid:
			return -1, false
		case shellExecutionEnd:
			return -1, state.readsInput(i == len(args)-1)
		case shellExecutionSkip:
			continue
		case shellExecutionShort:
			command, valid := state.commandIndex(args, i)
			if !valid {
				return -1, false
			}

			if command >= 0 {
				return command, false
			}
		default:
			return -1, state.readsInput(false)
		}
	}

	return -1, state.readsInput(true)
}

func classifyShellExecution(value shellValue) shellExecutionToken {
	if !value.known {
		return shellExecutionInvalid
	}

	if value.text == "--" {
		return shellExecutionEnd
	}

	if strings.HasPrefix(value.text, "--") {
		if shellExecutionLongFlags[value.text] {
			return shellExecutionSkip
		}

		return shellExecutionInvalid
	}

	if strings.HasPrefix(value.text, "-") && len(value.text) > 1 {
		return shellExecutionShort
	}

	return shellExecutionOperand
}

func (spec shellRedirectSpec) applies(fd string) bool {
	return spec.anyFD || fd == "" || generatedFD(fd) == spec.fd
}

func (s *shellExecutionState) readsInput(noOperand bool) bool {
	return !s.noexec && (s.stdin || noOperand)
}

func (s *shellExecutionState) commandIndex(args []shellValue, index int) (int, bool) {
	command, valid := shellExecutionFlags(args[index].text[1:], &s.stdin, &s.noexec)
	if !valid {
		return -1, false
	}

	if !command {
		return -1, true
	}

	if s.noexec || index+1 >= len(args) {
		return -1, false
	}

	return index + 1, true
}

func shellExecutionFlags(flags string, stdin, noexec *bool) (bool, bool) {
	command := false

	for _, flag := range flags {
		switch flag {
		case 'n', 'D':
			*noexec = true
		case 'c':
			command = true
		case 's':
			*stdin = true
		case 'e', 'u', 'f', 'x', 'v', 'l', 'p':
		default:
			return false, false
		}
	}

	return command, true
}

func catArguments(args []shellValue) ([]shellValue, bool, bool) {
	var files []shellValue

	options := true
	for _, value := range args {
		switch classifyCatArgument(value, options) {
		case catEndOptions:
			options = false
		case catFlags:
		case catInvalid:
			return nil, false, false
		default:
			files = append(files, value)
		}
	}

	input := len(files) == 0
	for _, value := range files {
		if value.known && value.text == "-" {
			input = true
		}
	}

	return files, input, true
}

func classifyCatArgument(value shellValue, options bool) catArgumentKind {
	if !value.known || !options {
		return catOperand
	}

	if value.text == "--" {
		return catEndOptions
	}

	if !strings.HasPrefix(value.text, "-") || value.text == "-" {
		return catOperand
	}

	if strings.HasPrefix(value.text, "--") {
		return catInvalid
	}

	for _, flag := range value.text[1:] {
		if !strings.ContainsRune("AbEenstTuv", flag) {
			return catInvalid
		}
	}

	return catFlags
}

func printfStringFormat(s string) (bool, bool) {
	uses := false

	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}

		i++
		if i == len(s) {
			return false, false
		}

		switch s[i] {
		case 's':
			uses = true
		case '%':
		default:
			return false, false
		}
	}

	return true, uses
}

// knownShellOperand reads one literal argv operand without shifting over an
// unknown expansion or a missing value.
func knownShellOperand(args []shellValue, index int) (shellValue, bool) {
	if index >= len(args) || !args[index].known {
		return shellValue{}, false
	}

	return args[index], true
}
