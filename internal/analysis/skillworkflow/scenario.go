package skillworkflow

import (
	"context"
	"path"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/artifactpath"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

type launch struct {
	language, helper, init string
}

type outputShape struct {
	keys map[string]struct{}
	span source.Span
}

func (b *Batch) check(ctx context.Context, inventory report.Artifact, spellings *pathSpellings, c candidate) (report.SkillWorkflow, bool) {
	marker := location(c.input, c.marker.Marker)
	if marker == nil {
		return report.SkillWorkflow{}, false
	}

	result := report.SkillWorkflow{Status: report.WorkflowUnverified, Reason: report.WorkflowExample, Marker: *marker}
	if c.incomplete {
		result.Reason = report.WorkflowLimit
		return result, true
	}

	if !c.marker.Ready {
		return result, true
	}

	unit := c.unit
	if len(unit.View.Text()) > maxExampleBytes || unit.Status == "budget_exceeded" {
		result.Reason = report.WorkflowLimit
		return result, true
	}

	plan, reason := parseScenario(ctx, c, &result)
	if reason != "" {
		result.Reason = reason
		return result, true
	}

	root := path.Dir(c.file.Metadata().Path)

	physicalOutput := path.Join(root, plan.path)
	if reason := spellings.checkOutput(ctx, inventory, root, physicalOutput); reason != "" {
		result.Reason = reason
		return result, true
	}

	model := plan.launch

	in := c.input
	if model.helper != "" {
		in, result.Reason = b.helper(inventory, root, model.helper, model.language)
		if result.Reason != "" {
			return result, true
		}
	}

	if model.init != "" {
		init, reason := b.helper(inventory, root, model.init, "")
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

	if model.language == "powershell" {
		result.Output = location(in, shape.span)
	} else {
		result.Output = in.unitLocation(shape.span)
	}

	if result.Output == nil {
		return result, true
	}

	result.Reason = ""

	result.Status = report.WorkflowMismatch
	if _, present := shape.keys[plan.key]; present {
		result.Status = report.WorkflowMatch
	}

	return result, true
}

type scenario struct {
	launch    launch
	producer  *shellsyntax.Command
	key, path string
}

func parseScenario(ctx context.Context, c candidate, result *report.SkillWorkflow) (scenario, report.SkillWorkflowReason) {
	unit := c.unit

	tree, ok := unit.Tree.(parse.ShellTree)
	if !ok || unit.Status != report.UnitParsedLimited || tree.ExecutionError != nil ||
		tree.Tree == nil || tree.Tree.OmittedExecution || len(tree.Tree.Statements) != 2 {
		return scenario{}, report.WorkflowSyntax
	}

	statements := tree.Tree.Statements

	producer, consumer := simpleCommand(statements[0]), simpleCommand(statements[1])
	if producer == nil || consumer == nil || statements[0].Next != "newline" ||
		(statements[1].Next != "" && statements[1].Next != "newline") {
		return scenario{}, report.WorkflowSyntax
	}

	result.Producer = c.unitLocation(producer.Span)
	result.Consumer = c.unitLocation(consumer.Span)

	if result.Producer == nil || result.Consumer == nil {
		return scenario{}, report.WorkflowSyntax
	}

	text := unit.View.Text()
	argv, ok := arguments(consumer, text)

	if !ok || len(consumer.Redirects) != 0 || len(argv) != 4 || argv[0] != "jq" || argv[1] != "-e" {
		return scenario{}, report.WorkflowSyntax
	}

	key, ok := jqKey(ctx, argv[2])
	if !ok {
		return scenario{}, report.WorkflowSyntax
	}

	producerArgs, ok := arguments(producer, text)
	if !ok || len(producerArgs) == 0 {
		return scenario{}, report.WorkflowSyntax
	}

	model, ok := launcher(producerArgs, producer.Redirects, text)
	if !ok {
		return scenario{}, report.WorkflowLanguage
	}

	result.Language = model.language
	produced, ok := redirectedPath(producer.Redirects, shellsyntax.RedirectOutput, shellsyntax.StdoutFD, text)
	requested, valid := localPath(argv[3])

	if !ok || !valid || produced != requested || path.Ext(produced) != ".json" {
		return scenario{}, report.WorkflowLink
	}

	return scenario{launch: model, producer: producer, key: key, path: produced}, ""
}

func jqKey(ctx context.Context, text string) (string, bool) {
	token, ok := strings.CutPrefix(text, "has(")
	if !ok {
		return "", false
	}

	token, ok = strings.CutSuffix(token, ")")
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

	command := statement.Commands[0]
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

func launcher(args []string, redirects []*shellsyntax.Redirect, markdownText string) (launch, bool) {
	if args[0] == "sqlite3" {
		return sqliteLauncher(args, redirects, markdownText)
	}

	if len(redirects) != 1 {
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

	if lang == language.TypeScript && strings.Contains("/"+name+"/", "/node_modules/") {
		return launch{}, false
	}

	return launch{language: lang, helper: name}, true
}

func sqliteLauncher(args []string, redirects []*shellsyntax.Redirect, markdownText string) (launch, bool) {
	if len(args) != 7 || !slices.Equal(args[:5], []string{"sqlite3", "-batch", "-list", "-noheader", "-init"}) ||
		args[6] != ":memory:" || len(redirects) != 2 {
		return launch{}, false
	}

	init, ok := localPath(args[5])

	helper, valid := redirectedPath(redirects, shellsyntax.RedirectInput, shellsyntax.StdinFD, markdownText)
	if !ok || !valid || init == helper || helperLanguage(helper) != language.SQL || helperLanguage(init) != language.SQL {
		return launch{}, false
	}

	return launch{language: language.SQL, helper: helper, init: init}, true
}

// pathSpellings is built once on demand for the marked target. Fold matches
// the capture namespace, while exact spellings still determine file identity.
type pathSpellings struct {
	names   map[string]string
	limited bool
}

func (p *pathSpellings) checkOutput(ctx context.Context, inventory report.Artifact, root, name string) report.SkillWorkflowReason {
	if !withinSkill(inventory, root, name, true) {
		return report.WorkflowLink
	}

	if p.names == nil && !p.limited {
		p.build(ctx, inventory.Files)
	}

	if p.limited {
		return report.WorkflowLimit
	}

	for part := name; part != "."; part = path.Dir(part) {
		if original, exists := p.names[artifactpath.Fold(part)]; exists && (part == name || original != part) {
			return report.WorkflowLink
		}
	}

	return ""
}

func (p *pathSpellings) build(ctx context.Context, files []report.File) {
	if len(files) > maxInventoryWork {
		p.limited = true
		return
	}

	p.names = make(map[string]string, len(files))
	work := 0

	for _, file := range files {
		for name := file.Path; name != "."; name = path.Dir(name) {
			work++
			if work > maxInventoryWork || work%64 == 0 && ctx.Err() != nil {
				p.limited = true
				return
			}

			folded := artifactpath.Fold(name)
			if known, exists := p.names[folded]; exists {
				if known == name {
					break // Its ancestors have already been inspected.
				}

				p.names[folded] = "" // Both spellings occur.
			} else {
				p.names[folded] = name
			}
		}
	}
}
