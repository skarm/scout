package skillworkflow

import (
	"context"
	"path"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

type launch struct {
	language, helper, init string
	commonJS               bool
}

type outputShape struct {
	keys map[string]struct{}
	span source.Span
}

func (b *Batch) check(ctx context.Context, inventory report.Artifact, spellings *pathSpellings, c candidate) (report.SkillWorkflow, bool) {
	marker := location(c.input, c.fence.Opening)
	if marker == nil || marker.Location.StartLine != marker.Location.EndLine {
		return report.SkillWorkflow{}, false
	}

	result := report.SkillWorkflow{Status: report.WorkflowUnverified, Reason: report.WorkflowExample, Marker: *marker}
	if c.incomplete {
		result.Reason = report.WorkflowLimit
		return result, true
	}

	if c.fence.Unclosed {
		return result, true
	}

	unit := c.unit
	if len(unit.View.Text()) > maxExampleBytes || unit.Status == report.UnitBudgetExceeded {
		result.Reason = report.WorkflowLimit
		return result, true
	}

	result.ConsumerTool = c.steps.reader.tool

	plan, reason := parseScenario(c, &result)
	if reason != "" {
		result.Reason = reason
		return result, true
	}

	root := path.Dir(c.file.Metadata().Path)
	if c.steps.piped && spellings.names == nil && !spellings.limited {
		spellings.build(ctx, inventory.Files)
	}

	if spellings.limited {
		result.Reason = report.WorkflowLimit
		return result, true
	}

	if !c.steps.piped {
		physicalOutput := path.Join(root, plan.path)
		if reason := spellings.checkOutput(ctx, inventory, root, physicalOutput); reason != "" {
			result.Reason = reason
			return result, true
		}
	}

	reader, reason := b.checkConsumer(ctx, inventory, spellings, root, c.steps.reader, c.steps.piped, &result)
	if reason != "" {
		result.Reason = reason
		return result, true
	}

	if reader.path != plan.path {
		result.Reason = report.WorkflowLink
		return result, true
	}

	model := plan.launch
	if reason := b.checkRuntime(inventory.Files, spellings, root, model); reason != "" {
		result.Reason = reason
		return result, true
	}

	in := c.input
	if model.helper != "" {
		in, result.Reason = b.helper(inventory, spellings, root, model.helper, model.language)
		if result.Reason != "" {
			return result, true
		}
	}

	if model.init != "" {
		init, reason := b.helper(inventory, spellings, root, model.init, "")
		if reason != "" {
			result.Reason = reason
			return result, true
		}

		if strings.Trim(init.file.Content(), " \t\r\n") != "" {
			result.Reason = report.WorkflowOutput
			return result, true
		}
	}

	shape, ok := output(ctx, in, model, plan.producer)

	result.Reason = report.WorkflowOutput
	if !ok {
		return result, true
	}

	if model.language == "powershell" || model.language == language.SQL {
		result.Output = location(in, shape.span)
	} else {
		result.Output = in.unitLocation(shape.span)
	}

	if result.Output == nil {
		return result, true
	}

	result.Reason = ""

	result.Status = report.WorkflowMismatch
	if _, present := shape.keys[reader.key]; present {
		result.Status = report.WorkflowMatch
	}

	return result, true
}

type scenario struct {
	launch   launch
	producer *shellsyntax.Command
	path     string
}

func parseScenario(c candidate, result *report.SkillWorkflow) (scenario, report.SkillWorkflowReason) {
	steps := c.steps
	result.Producer = c.unitLocation(steps.producer.Span)
	result.Consumer = c.unitLocation(steps.consumer.Span)

	if result.Producer == nil || result.Consumer == nil {
		return scenario{}, report.WorkflowSyntax
	}

	if steps.reason != "" {
		return scenario{}, steps.reason
	}

	text := c.unit.View.Text()
	model := steps.launch

	result.Language = model.language
	if steps.piped {
		return scenario{launch: model, producer: steps.producer}, ""
	}

	produced, ok := redirectedPath(steps.producer.Redirects, shellsyntax.RedirectOutput, shellsyntax.StdoutFD, text)
	if !ok || path.Ext(produced) != ".json" {
		return scenario{}, report.WorkflowLink
	}

	return scenario{launch: model, producer: steps.producer, path: produced}, ""
}

type preparedSteps struct {
	producer, consumer *shellsyntax.Command
	reader             consumerSpec
	launch             launch
	reason             report.SkillWorkflowReason
	piped              bool
}

// prepareSteps recognizes a file handoff or a two-command stdout pipeline.
func prepareSteps(ctx context.Context, unit document.Unit, helperCode func(string, string) bool) (preparedSteps, bool) {
	tree, ok := unit.Tree.(parse.ShellTree)
	if !ok || tree.Tree == nil {
		return preparedSteps{}, false
	}

	text := unit.View.Text()

	statements := tree.Tree.Statements
	for i, stmt := range statements {
		if ctx.Err() != nil {
			break
		}

		steps, recognized := workflowPair(ctx, statements, i, text, helperCode)
		if recognized {
			if unit.Status != report.UnitParsedLimited || tree.ExecutionError != nil || tree.Tree.OmittedExecution ||
				stmt.Next != "" && stmt.Next != "newline" && stmt.Next != ";" {
				steps.reason = report.WorkflowSyntax
			}

			return steps, true
		}
	}

	return preparedSteps{}, false
}

func workflowPair(ctx context.Context, statements []*shellsyntax.Statement, i int, text string, helperCode func(string, string) bool) (preparedSteps, bool) {
	stmt := statements[i]
	producer, consumer, piped := (*shellsyntax.Command)(nil), (*shellsyntax.Command)(nil), false
	standalone := false

	switch {
	case !stmt.Negated && !stmt.Background && len(stmt.Commands) == 2 && slices.Equal(stmt.Pipes, []string{"|"}):
		producer, consumer, piped = checkedCommand(stmt.Commands[0]), checkedCommand(stmt.Commands[1]), true
		standalone = len(statements) == 1
	case i != 0:
		prior := statements[i-1]
		producer, consumer = simpleCommand(prior), simpleCommand(stmt)
		standalone = len(statements) == 2 && (prior.Next == "newline" || prior.Next == ";" || prior.Next == "&&")
	}

	if producer == nil || consumer == nil || !piped && !slices.ContainsFunc(producer.Redirects, stdoutRedirect) {
		return preparedSteps{}, false
	}

	reader, recognized := parseConsumerCommand(ctx, consumer, text, piped)
	if !recognized || reader.helper != "" && reader.argument == "" && !reader.stdin && !helperCode(reader.tool, reader.helper) {
		return preparedSteps{}, false
	}

	steps := preparedSteps{producer: producer, consumer: consumer, reader: reader, piped: piped}

	args, literal := arguments(producer, text)
	if !standalone || !literal {
		steps.reason = report.WorkflowSyntax
	} else if model, ok := launcher(args, producer.Redirects, text, piped); ok {
		steps.launch = model
	} else {
		steps.reason = report.WorkflowLanguage
	}

	return steps, true
}

func stdoutRedirect(redirect *shellsyntax.Redirect) bool {
	return redirect.Op == shellsyntax.RedirectOutput && (redirect.FD == "" || redirect.FD == shellsyntax.StdoutFD)
}

func jqKey(ctx context.Context, text string) (string, bool) {
	text = strings.TrimSpace(text)

	token, ok := strings.CutPrefix(text, "has(")
	if !ok {
		return "", false
	}

	token, ok = strings.CutSuffix(token, ")")

	token = strings.TrimSpace(token)
	if !ok || len(token) < 2 || token[0] != '"' || token[len(token)-1] != '"' {
		return "", false
	}

	key, err := jsonconfig.ParseWithNodeLimit(ctx, token, 1)
	if err != nil || key.Kind != jsonconfig.KindString {
		return "", false
	}

	return key.String, true
}

func simpleCommand(statement *shellsyntax.Statement) *shellsyntax.Command {
	if statement.Negated || statement.Background || len(statement.Commands) != 1 || len(statement.Pipes) != 0 {
		return nil
	}

	return checkedCommand(statement.Commands[0])
}

func checkedCommand(command *shellsyntax.Command) *shellsyntax.Command {
	if len(command.Words) == 0 || len(command.Assignments) != 0 || command.Subshell != nil || command.Group != nil ||
		command.Prelude != nil || len(command.Alternatives) != 0 || command.FunctionBody != nil ||
		command.Declaration != "" || command.ReadOnlyTest || len(command.Invalidates) != 0 {
		return nil
	}

	return command
}

func arguments(command *shellsyntax.Command, markdownText string) ([]string, bool) {
	args := make([]string, len(command.Words))
	for i, word := range command.Words {
		var ok bool

		args[i], ok = literal(word, markdownText)
		if !ok || word.Writes {
			return nil, false
		}
	}

	return args, true
}

// Markdown examples model CRLF as a line ending. The shared shell parser keeps
// the physical CR in an unquoted word. Only remove that terminal byte.
func literal(word *shellsyntax.Word, markdownText string) (string, bool) {
	value, ok := word.Literal()
	if ok && strings.HasSuffix(value, "\r") && len(word.Parts) != 0 && word.Span.End < len(markdownText) {
		last := word.Parts[len(word.Parts)-1]

		end := word.Span.End
		if !last.Quoted && last.Span.End == end && markdownText[end-1:end+1] == "\r\n" {
			value = strings.TrimSuffix(value, "\r")
		}
	}

	return value, ok
}

func redirectedPath(redirects []*shellsyntax.Redirect, op, fd, markdownText string) (string, bool) {
	for _, redirect := range redirects {
		if redirect.Op != op || redirect.FD != "" && redirect.FD != fd {
			continue
		}

		text, ok := literal(redirect.Target, markdownText)
		if !ok {
			return "", false
		}

		return localPath(text)
	}

	return "", false
}

func launcher(args []string, redirects []*shellsyntax.Redirect, markdownText string, piped bool) (launch, bool) {
	redirectCount := 1
	if piped {
		redirectCount = 0
	}

	if args[0] == "sqlite3" {
		return sqliteLauncher(args, redirects, markdownText, redirectCount+1)
	}

	if len(redirects) != redirectCount {
		return launch{}, false
	}

	var lang string

	switch {
	case args[0] == "printf" && len(args) == 3 && args[1] == `%s\n`:
		return launch{language: language.Shell}, true
	case len(args) == 2 && (args[0] == "sh" || args[0] == "bash"):
		lang = language.Shell
	case len(args) == 4 && slices.Equal(args[:3], []string{"python3", "-I", "-S"}):
		lang = language.Python
	case len(args) == 2 && args[0] == "node":
		lang = helperLanguage(args[1])
		if lang != language.JavaScript && lang != language.TypeScript {
			return launch{}, false
		}
	case len(args) == 3 && slices.Equal(args[:2], []string{"go", "run"}) && strings.HasPrefix(args[2], "./"):
		lang = language.Go
	case len(args) == 5 && slices.Equal(args[:4], []string{"pwsh", "-NoProfile", "-NonInteractive", "-File"}):
		lang = "powershell"
	default:
		return launch{}, false
	}

	name, ok := localPath(args[len(args)-1])
	if !ok || helperLanguage(name) != lang {
		return launch{}, false
	}

	return launch{language: lang, helper: name}, true
}

func sqliteLauncher(args []string, redirects []*shellsyntax.Redirect, markdownText string, redirectCount int) (launch, bool) {
	if len(args) != 7 || !slices.Equal(args[:5], []string{"sqlite3", "-batch", "-list", "-noheader", "-init"}) ||
		args[6] != ":memory:" || len(redirects) != redirectCount {
		return launch{}, false
	}

	init, ok := localPath(args[5])

	helper, valid := redirectedPath(redirects, shellsyntax.RedirectInput, shellsyntax.StdinFD, markdownText)
	if !ok || !valid || init == helper || helperLanguage(helper) != language.SQL || helperLanguage(init) != language.SQL {
		return launch{}, false
	}

	return launch{language: language.SQL, helper: helper, init: init}, true
}
