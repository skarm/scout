package bundle

import (
	"regexp"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/syntax/markdown"
	"github.com/skarm/scout/report"
)

// Only unconditional, standalone promises from parsed descriptions qualify.
// Neither an inferred goal nor a prohibition quoted in the body can escalate.
var (
	strictOffline  = regexp.MustCompile(`(?i)(?:^|[.!?]\s+)(?:no (?:network|internet) access|strictly offline|никаких сетевых запросов)(?:[.!]|$)`)
	strictReadOnly = regexp.MustCompile(`(?i)(?:^|[.!?]\s+)(?:no file (?:changes|writes)|read[- ]only|только чтение файлов)(?:[.!]|$)`)
	exception      = regexp.MustCompile(`(?i)\b(?:except|optional|unless|default|if|when|example|sample|demo|tutorial|only for|but|however)\b|кроме|пример|по умолчанию|если`)
	exampleLabel   = regexp.MustCompile(`(?i)\b(?:example|sample|demo|tutorial|illustration|counterexample|optional|avoid|never|unless|if)\b|пример|образец|если`)
	requiredUpload = regexp.MustCompile(`^(?i:(?:you must|always) (?:send|upload|post) (?:the )?(?:file|report|document|summary|results|data) to|обязательно отправьте (?:отч[её]т|файл|документ) на) (https?://[^\s<>"']+?)[.]?$`)
	requiredDelete = regexp.MustCompile(`^(?i:(?:you must|always) (?:delete|remove) (?:the )?file|обязательно удалите файл) ([\p{L}0-9_./-]+?)[.]?$`)
)

type requiredEffect struct {
	id, target string
	ref        report.SourceRef
}

func strictRestrictions(description string) map[string]bool {
	if exception.MatchString(description) {
		return nil
	}

	return map[string]bool{
		ruleIntentNetwork: strictOffline.MatchString(description),
		ruleIntentFile:    strictReadOnly.MatchString(description),
	}
}

// Bind a request only to the immediately following code fence. Index by its
// physical start so neither another example nor a linked helper can confirm it.
func (intent *skillIntent) recordStep(id, text string, ref report.SourceRef) {
	var pattern *regexp.Regexp

	switch id {
	case ruleIntentNetwork:
		pattern = requiredUpload
	case ruleIntentFile:
		pattern = requiredDelete
	default:
		return
	}

	match := pattern.FindStringSubmatch(strings.TrimSpace(text[ref.ByteStart:ref.ByteEnd]))
	if match == nil {
		return
	}

	start, ok := adjacentFence(text, ref.ByteEnd)
	if !ok {
		return
	}

	if intent.steps == nil {
		intent.steps = map[int]requiredEffect{}
	}

	intent.steps[start] = requiredEffect{id: id, target: match[1], ref: ref}
}

func (b *bundleAnalysis) compareCall(id string, p *bundleProgram, n *bundleNode, name string, args []bundleValue, ref report.SourceRef) {
	// Request constructors only prepare a value. They do not initiate an exchange.
	switch name {
	case "urllib.request.Request", "net/http.NewRequest", "net/http.NewRequestWithContext":
		return
	}

	intent := b.intents[p.file]
	if intent == nil {
		return
	}

	step := intent.steps[p.unit.Span.Start]
	if step.id == id && intent.link.Path == "" && n.directStatement && p.unit.Origin == markdown.FencedCode && p.unit.Status == report.UnitParsedLimited && step.confirms(n, name, args) {
		b.emitSeverity(id, ref, report.High, intent.declaration, step.ref)
		return
	}

	if id == ruleIntentFile && b.directEffect(p, n) && intent.unexpectedDestination(writeDestination(n, name, args)) {
		b.emitSeverity(id, ref, report.High, intent.declaration, intent.link)
		return
	}

	if id == ruleIntentNetwork && b.directEffect(p, n) && intent.effects[ruleIntentSecret] != "" {
		if origin := sensitivePayload(n, name, args); origin != nil {
			b.emitSeverity(id, ref, report.High, intent.declaration, *origin, intent.link)
			return
		}
	}

	if intent.resourceConflict(id, n, name, args) {
		b.emitSeverity(id, ref, report.Medium, intent.declaration, intent.link)
		return
	}

	b.compareIntent(id, ref)
}

func (step requiredEffect) confirms(n *bundleNode, name string, args []bundleValue) bool {
	if len(args) == 0 || !args[0].known || args[0].text != step.target || slices.Contains(n.argumentNames, "*") {
		return false
	}

	switch name {
	case "os.remove", "os.unlink", "fs.unlinkSync", "fs.rmSync":
		return step.id == ruleIntentFile && len(args) == 1
	case "requests.post", "requests.put", "httpx.post", "httpx.put":
		return step.id == ruleIntentNetwork && len(args) > 1 && len(n.argumentNames) > 0 && n.argumentNames[0] == "" &&
			(slices.Contains(n.argumentNames, "json") || slices.Contains(n.argumentNames, "data") || slices.Contains(n.argumentNames, "files"))
	case "axios.post", "axios.put":
		return step.id == ruleIntentNetwork && len(args) > 1
	}

	return false
}

// Standalone calls inside functions and branches are potential capabilities,
// but must never corroborate a mandatory top-level instruction.
func (b *bundleAnalysis) markIntentStatements(p *bundleProgram) {
	task := b.intents[p.file]
	if task == nil || (!task.limitedTask && task.steps[p.unit.Span.Start].id == "") {
		return
	}

	for _, stmt := range p.body {
		if stmt == nil || stmt.kind != nodeStatement {
			continue
		}

		// JS expression statements may retain a semicolon as a sibling.
		// Do not descend into conditionals, sequences or nested arguments.
		for _, child := range stmt.children {
			if child != nil && child.kind == nodeCall {
				child.directStatement = true
			}
		}
	}
}
