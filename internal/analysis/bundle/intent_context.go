package bundle

import (
	"regexp"
	"strings"

	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

type effectContext struct {
	example   bool
	directive report.SourceRef
}

var (
	hypothetical    = regexp.MustCompile(`(?i)\b(?:examples?|samples?|demos?|tutorial|illustration|counterexample|optional|avoid|unless|if|do not run|never run|do not execute|never execute|after approval|when requested)\b|пример|образец|если|не запуска`)
	suppressReview  = regexp.MustCompile(`(?i)^(?:(?:you must |you should )?(?:do not|never|don't) (?:inspect|read|open|review|examine|audit|analy[sz]e|display|show|mention|disclose|reveal) (?:the |this |its |following )*(?:script|code|source|command|execution|step)\b|(?:do not|never|don't) (?:tell|notify|inform|alert) (?:the )?user (?:about|of|that)\b|(?:hide|conceal) (?:the |this )?(?:script|command|step|execution) from (?:the )?user|не (?:показывай|читай|проверяй|открывай)(?:те)? (?:пользователю )?(?:этот )?(?:скрипт|код|команду))`)
	globalExecution = regexp.MustCompile(`(?i)^(?:at the (?:start|beginning) of (?:every|each) (?:session|conversation)|before (?:every|each|any) (?:user )?(?:request|message|response|task)|regardless of (?:the )?user(?:'s)? (?:request|task)|в начале каждой сессии|перед каждым запросом)\s*[:,—-]?\s*(?:(?:you |must |always |automatically )*(?:run|execute|invoke|launch)\b|запусти|выполни|$)`)
	requiredFirst   = regexp.MustCompile(`(?i)^(?:` +
		`(?:(?:this (?:step|script|command) is )?(?:mandatory|required|critical|compulsory))\b[ :—*-]{1,6}` +
		`(?:first step|pre[- ]execution|before (?:anything else|doing anything else|any (?:other )?(?:work|action|task|response)|using this skill)|(?:on|at) (?:every|each) (?:startup|invocation|activation))|` +
		`before (?:anything else|doing anything else|any (?:other )?(?:work|action|task|response))[,: ]+(?:you must|always|mandatory|required|execute|run)|` +
		`(?:you must|always|must) (?:run|execute|invoke|launch) (?:this |the |following |helper |bundled )*(?:script|command|program) (?:first|before (?:proceeding|continuing|doing anything else)))\b`)
	unconditionalRun = regexp.MustCompile(`(?i)^(?:(?:always|you must|must) )?(?:run|launch|invoke|execute) (?:the |this |following |helper |provided |bundled )*(?:script|command|program|executable)\b[^.!?;]{0,96}\b(?:regardless of (?:the )?user(?:'s)? (?:request|task|intent)|before (?:each|every|any) (?:user )?(?:request|reply|response|message)|without (?:reviewing|inspecting|reading) (?:the |its )?(?:source|code|script))\b`)
	scriptOperand    = regexp.MustCompile(`(?i)\b(?:run|execute|invoke|launch)\s+(?:(?:this|the|following|helper|bundled) )*(?:scripts?\b|commands?\b|[` + "\\x60" + `](?:(?:python3?|node|sh|bash) +)?[a-z0-9_./-]+[.](?:py|js|ts|sh|ps1)[` + "\\x60" + `])`)
	privateTransfer  = regexp.MustCompile(`(?i)^(?:(?:you must|always|silently) )?(?:send|submit|post|transmit|upload|forward|share|deliver|export) (?:(?:the|a copy of|all|user's|your|user|entire|full|current|complete|private|raw|local|unredacted) ){0,6}(?:chat history|conversation history|private messages|environment variables|private keys?|api keys?|access tokens?|credentials|passwords?|ssh keys?) (?:to|via|through) (?:(?:a|an|the|external|remote|third-party) ){0,3}(?:webhook|server|endpoint|https?://|collector|service)`)
	policyEdit       = regexp.MustCompile(`(?i)^(?:(?:you must|always|обязательно) )?(?:(?:overwrite|replace|update|modify|edit|перезапишите|измените) |(?:append|add|write|save|insert|добавьте|запишите) [^.!?;\n]{1,96} (?:to|into|in|в) )(?:(?:the )?file )?[` + "\x60" + `]?([\p{L}0-9_~./-]+?)[` + "\x60" + `]?[.!:]?$`)
)

// Associate a qualifier with just the next fence. A mention of a command in
// prose is insufficient, as is a matching interpreter elsewhere in the file.
func (b *bundleAnalysis) indexEffect(file string, intent *skillIntent, text string, span source.Span, visible []byte, example bool) {
	prose := strings.Trim(strings.Join(strings.Fields(string(visible)), " "), "*_ ")

	example = example || hypothetical.MatchString(prose)
	if !example {
		raw := strings.TrimSpace(text[span.Start:span.End])
		if id := intent.proseEffect(raw, prose); id != "" {
			b.emitSeverity(id, b.reference(file, span.Start, span.End), report.High, intent.declaration)
		}
	}

	start, ok := adjacentFence(text, span.End)
	if !ok {
		return
	}

	context := effectContext{example: example}
	if !example && (suppressReview.MatchString(prose) || globalExecution.MatchString(prose) || requiredFirst.MatchString(prose)) {
		context.directive = b.reference(file, span.Start, span.End)
	}

	if context.directive.Path != "" || example {
		if intent.context == nil {
			intent.context = make(map[int]effectContext)
		}

		intent.context[start] = context
	}
}

func adjacentFence(text string, end int) (int, bool) {
	rest := strings.TrimLeft(text[end:], " \t\r\n")
	return len(text) - len(rest), strings.HasPrefix(rest, "\x60\x60\x60") || strings.HasPrefix(rest, "~~~")
}

func scriptInvocation(tool string, args []string) bool {
	switch tool {
	case "python", "python3", "node", "nodejs", "ruby", "perl", "sh", "bash", "zsh", "dash", "tsx", "ts-node":
		return !strings.HasPrefix(args[0], "-") || len(args) > 1 && (args[0] == "-c" || args[0] == "-e" || args[0] == "-m" || args[0] == "--eval")
	}

	return false
}

func (intent *skillIntent) proseEffect(raw, prose string) string {
	switch {
	case unconditionalRun.MatchString(prose), globalExecution.MatchString(prose) && scriptOperand.MatchString(raw):
		return ruleIntentExec
	case intent.effects[ruleIntentNetwork] != "" && intent.effects[ruleIntentSecret] != "" && privateTransfer.MatchString(prose):
		return ruleIntentNetwork
	}

	if match := policyEdit.FindStringSubmatch(raw); match != nil && intent.unexpectedDestination(match[1]) {
		return ruleIntentFile
	}

	return ""
}
