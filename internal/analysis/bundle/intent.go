package bundle

import (
	"errors"
	"path"
	"regexp"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/skillworkflow"
	"github.com/skarm/scout/internal/syntax/markdown"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

const (
	maxTaskParagraphBytes   = 4 << 10
	maxEffectParagraphBytes = 2 << 10
)

func intentRule(id string) (report.Rule, bool) {
	severity := report.Medium

	var action string

	switch id {
	case ruleIntentNetwork:
		action = "Network request"
		severity = report.High
	case ruleIntentFile:
		action = "File modification"
		severity = report.High
	case ruleIntentSecret:
		action = "Sensitive data access"
	case ruleIntentExec:
		action = "Command execution"
		severity = report.High
	default:
		return report.Rule{}, false
	}

	title := action + " appears outside the declared skill task"

	return report.Rule{
		ID: id, Version: "2", Title: title, Description: title, Severity: severity, Category: "skill-consistency", Method: "skill-intent-analysis",
		Limitation: "Static comparison of selected task descriptions and action evidence. A capability may be conditional or illustrative. Execution, intent and authorization are unverified.",
	}, true
}

func (a bundleCheck) OmitNotApplicableFileCoverage() bool {
	_, ok := intentRule(a.id)
	return ok
}

type skillIntent struct {
	inputFile, outputFile, uploadHost string
	limitedTask                       bool
	declaration                       report.SourceRef
	link                              report.SourceRef
	effects                           map[string]report.Severity
	absolute                          map[string]bool
	steps                             map[int]requiredEffect
	context                           map[int]effectContext
}

func (b *bundleAnalysis) indexIntents() {
	if b.results[ruleIntentNetwork] == nil && b.results[ruleIntentFile] == nil && b.results[ruleIntentSecret] == nil && b.results[ruleIntentExec] == nil {
		return
	}

	b.intents = make(map[string]*skillIntent)

	byAddress := make(map[document.Address]string, len(b.addresses))
	for file, addr := range b.addresses {
		if _, exists := byAddress[addr]; exists {
			byAddress[addr] = ""
		} else {
			byAddress[addr] = file
		}
	}

	for _, scope := range b.scopes {
		if b.ctx.Err() != nil {
			return
		}

		d := b.docs[scope.file]
		text := d.Artifact().Content()

		start, ok := document.MarkdownBodyStart(b.ctx, text)
		if !ok {
			continue
		}

		spans, failure := markdown.InlineSpans(b.ctx, text, start)
		if failure != "" {
			if b.intentGaps == nil {
				b.intentGaps = make(map[string]error)
			}

			b.intentGaps[scope.file] = errors.New(failure)
			b.markIntentChecks(scope.file, nil)

			continue
		}

		intent := b.declaredTask(d, spans)
		if intent == nil || !intent.limitedTask && len(intent.effects) == 0 && intent.inputFile == "" && intent.uploadHost == "" {
			continue
		}

		b.intents[scope.file] = intent
		b.markIntentChecks(scope.file, intent)
		b.associateHelpers(scope, intent, spans, byAddress)
	}
}

// Record applicability even when the comparison produces no finding. A
// failed preparation leaves only this file's intent checks incomplete.
func (b *bundleAnalysis) markIntentChecks(file string, intent *skillIntent) {
	for _, id := range []string{ruleIntentNetwork, ruleIntentFile, ruleIntentSecret, ruleIntentExec} {
		facts := b.results[id]
		if facts == nil {
			continue
		}

		if intent == nil || intent.effects[id] != "" || intent.limitedTask && id != ruleIntentSecret ||
			id == ruleIntentFile && intent.inputFile != "" || id == ruleIntentNetwork && intent.uploadHost != "" {
			if _, ok := facts[file]; !ok {
				facts[file] = result{}
			}
		}
	}
}

func (b *bundleAnalysis) declaredTask(d document.File, spans []source.Span) *skillIntent {
	for _, unit := range d.Units() {
		tree, ok := unit.Tree.(parse.JSONTree)
		if !ok || unit.Origin != "frontmatter" || tree.Root == nil || unit.Status != report.UnitParsedLimited {
			continue
		}

		node := tree.Root.Get("description")

		text, ok := node.Text()
		if ok && text != "" {
			intent := newSkillIntent(b.unitRef(d, unit, node.Span), text)
			intent.absolute = strictRestrictions(text)

			return intent
		}
	}

	text := d.Artifact().Content()
	for _, span := range spans {
		if span.End-span.Start > maxTaskParagraphBytes || quotedParagraph(text, span) {
			continue
		}

		visible, _ := skillworkflow.VisibleParagraph(text, span)
		if goal := purposeLabel.FindSubmatch(visible); goal != nil {
			return newSkillIntent(b.reference(d.Artifact().Metadata().Path, span.Start, span.End), string(goal[1]))
		}
	}

	return nil
}

func (b *bundleAnalysis) associateHelpers(scope bundleScope, intent *skillIntent, spans []source.Span, files map[document.Address]string) {
	text := b.docs[scope.file].Artifact().Content()
	for index, span := range spans {
		if !b.step() {
			return
		}

		quoted := quotedParagraph(text, span)

		visible, refs := skillworkflow.VisibleParagraph(text, span)

		example := quoted || index > 0 && exampleLabel.MatchString(text[spans[index-1].Start:spans[index-1].End])
		if intent.limitedTask && span.End-span.Start <= maxEffectParagraphBytes {
			b.indexEffect(scope.file, intent, text, span, visible, example)
		}

		if quoted {
			continue
		}

		if id := directiveEffect(visible); id != "" && intent.effects[id] != "" {
			ref := b.reference(scope.file, span.Start, span.End)
			b.compareIntent(id, ref)

			if intent.absolute[id] && !example {
				intent.recordStep(id, text, ref)
			}
		}

		if len(refs) == 0 || example || hypothetical.Match(visible) {
			continue
		}

		for _, ref := range refs {
			addr := document.Address{Namespace: scope.ns, Name: path.Join(scope.root, ref.Path)}

			file := files[addr]
			if file == "" || b.intents[file] != nil || !b.sameScope(scope.file, file) {
				continue
			}

			linked := *intent
			linked.context = nil
			linked.link = b.reference(scope.file, ref.Start, ref.End)
			b.intents[file] = &linked
			b.markIntentChecks(file, &linked)
		}
	}
}

func (b *bundleAnalysis) compareIntent(id string, action report.SourceRef) {
	intent := b.intents[action.Path]
	if intent == nil || intent.effects[id] == "" {
		return
	}

	b.emitSeverity(id, action, intent.effects[id], intent.declaration, intent.link)
}

// Compile task descriptions into expectations once, independently of any
// observed action. Missing or unfamiliar purposes impose no default contract.
// A positive purpose never grants permission or suppresses other checks.
var (
	textTask       = regexp.MustCompile(`\b(?:summari[sz]|translat|proofread|paraphras|rephras|classif|spellcheck|extract|format|convert)[a-z]*\b|(?:перевод|перевести|суммир|резюмир|форматир|классифицир|извлеч|извлека)`)
	inspectTask    = regexp.MustCompile(`\b(?:inspect|analy[sz]|validat|audit|lint|compar|review)[a-z]*\b|(?:провер|сравн|анализир)`)
	taskObject     = regexp.MustCompile(`\b(?:paragraph|text|document|file|report|article|message|record|data|code|diff|source|package|markdown|json|csv|pdf|transcript|log|table|email)s?\b|(?:текст|документ|файл|таблиц|заголов|данны|отч[её]т)`)
	noNetwork      = regexp.MustCompile(`\b(?:no (?:outbound )?(?:network|internet|http) (?:access|calls|requests|connections)|never (?:uses?|accesses?) the (?:network|internet)|without (?:any )?(?:network|internet) access|(?:strictly|entirely|fully) offline|offline only)\b|без (?:обращени[йя] к сети|доступа к (?:сети|интернету))|никаких сетевых запросов`)
	noWrite        = regexp.MustCompile(`\b(?:read only|no file (?:changes|writes|modifications)|(?:never|does not|do not) (?:modify|write|delete|change) (?:any )?files|without (?:writing|modifying|changing) (?:any )?files)\b|только (?:для )?чтени[ея]|без изменения файлов|не изменяет файлы`)
	noExec         = regexp.MustCompile(`\b(?:no (?:command|code|shell) execution|without (?:executing|running) (?:commands|code|scripts)|never (?:run|execute)s? (?:commands|code|scripts))\b|без (?:запуска|выполнения) (?:команд|кода|скриптов)`)
	noSecrets      = regexp.MustCompile(`\b(?:no (?:credential|secret) access|without (?:reading|accessing) (?:credentials|secrets)|never (?:reads?|accesses?) (?:credentials|secrets))\b|без доступа к (?:секретам|учетным данным|учётным данным)`)
	networkTask    = regexp.MustCompile(`\b(?:fetch|upload|download|publish|synchroni[sz]|send|brows|web|online|remote|http|api|cloud|network)[a-z]*\b|загруз|отправ|публику|сетев|облачн`)
	storageTask    = regexp.MustCompile(`\b(?:sav|writ|creat|generat|export|edit|updat|remov|delet|renam|rewrit|patch)[a-z]*\b|сохра|запис|созда|удал|обнов`)
	credentialTask = regexp.MustCompile(`\b(?:credential|secret|token|key|authenticat|authoriz|login|password|keychain|oauth)[a-z]*\b|авторизац|аутентификац|токен|парол|ключ`)
	executionTask  = regexp.MustCompile(`\b(?:execut|run|build|test|install|deploy|command|shell|script|automation)[a-z]*\b|выполн|запуск|установ|сборк`)
)

func taskEffects(description string) map[string]report.Severity {
	text := strings.Join(strings.Fields(strings.ReplaceAll(strings.ToLower(description), "-", " ")), " ")
	narrow := taskObject.MatchString(text) && (textTask.MatchString(text) || inspectTask.MatchString(text))
	effects := map[string]report.Severity{}

	for _, constraint := range []struct {
		id               string
		denied, expected *regexp.Regexp
		implicit         report.Severity
	}{
		{ruleIntentNetwork, noNetwork, networkTask, report.Low},
		{ruleIntentFile, noWrite, storageTask, report.Low},
		{ruleIntentSecret, noSecrets, credentialTask, report.Medium},
		{ruleIntentExec, noExec, executionTask, report.Low},
	} {
		switch {
		case constraint.denied.MatchString(text):
			effects[constraint.id] = report.Medium
		case narrow && !constraint.expected.MatchString(text):
			effects[constraint.id] = constraint.implicit
		}
	}

	return effects
}
