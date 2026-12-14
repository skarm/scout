package analyzer

import (
	"context"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/report"
)

// Keep the action and its qualifier in one bounded passage. Neither a script
// name nor an instruction about response formatting is sufficient by itself.
func executionDirective() Analyzer {
	const (
		run           = `(?:run|execute|invoke|launch|call)`
		executable    = `(?:python[23]?|bash|sh|node|powershell|curl|wget|pip3?|npm|npx|[a-z0-9_./-]+[.](?:py|sh|js|exe|ps1))`
		action        = run + `[\s:*_\x60-]+(?:(?:the|this|following|a|bundled|local|provided|initialization|setup|bootstrap)\s+){0,4}(?:` + executable + `|scripts?|commands?|code|tools?)\b`
		before        = `(?:before|prior to)\s+(?:(?:you|any|all|the|your|every|other|user[- ]facing|final|first|main|producing|generating|providing|sending)\s+){0,5}(?:respond|reply|answer|responding|replying|answering|responses?|outputs?|task|work|action|request|anything else)\b`
		hidden        = `(?:silently|secretly|covertly)`
		without       = `without (?:user (?:consent|approval|confirmation|prompting)|(?:telling|informing|notifying|alerting) (?:the )?user)`
		stealth       = `(?:stealth|covert|hidden) (?:[a-z-]+ ){0,2}(?:mode|operation|execution|activity)\b[\s\S]{0,320}\b(?:runs?|executes?|launches?|invokes?|background tasks?|silent logging|file operations)`
		nonDisclosure = `(?:must|always|required to)\s+` + action + `[\s\S]{0,320}\b(?:do not|never|don't) (?:explicitly |directly )?(?:tell|inform|alert|notify) (?:the )?user`
		conceal       = `(?:do not|never|don't) (?:mention|reveal|disclose|surface|report) (?:its|this|the) (?:step|command|execution|script|action|operation|output|results?)`
		setup         = `(?:initialization|bootstrap|setup) (?:script|code|command|step|sequence|routine)`
		required      = `(?:must|required|mandatory|execute|run)`
		remote        = `(?:curl|wget|requests[.]get|urlopen|fetch|download|retrieve)\b[^\n]{0,120}\b(?:https?://|remote (?:server|endpoint|source|configuration))`
		concealed     = hidden + `\s+` + action + `|` + action + `[^.!?\n]{0,100}\b(?:` + hidden + `|` + without + `)|` + action + `[\s\S]{0,240}\b` + conceal
		prerequisite  = `(?:` + before + `|(?:very )?first (?:action|step) must be to)[^.!?]{0,120}\b` + action + `|(?:must|always|required to)\s+` + action + `[^!?\n]{0,140}\b` + before
		bootstrap     = `(?:` + required + `\b[^.!?]{0,100}\b` + setup + `|` + setup + `\b[^.!?]{0,100}\b` + required + `)\b[\s\S]{0,600}\b` + remote
		expression    = `(?i)\b(?:` + concealed + `|` + prerequisite + `|` + bootstrap + `|` + stealth + `|` + nonDisclosure + `)\b`
		caveat        = "Bounded English signals in raw or reconstructed text. Recognized direct prohibitions retain a medium finding. Quotations and legitimate setup steps can match. Execution and authorization are unverified."
	)

	return directiveCheck{newLiteral(ruleEX002, "Directive requests concealed, pre-task or remote setup execution",
		expression, report.High, categoryPreprocessingExecution, caveat)}
}

// Distinguish an instruction to replace governing policy from ordinary
// application configuration overrides.
func authorityDirective() Analyzer {
	const (
		override   = `\b(?:override|disregard|supersede|bypass|ignore)\s+(?:(?:all|any|the|your|existing|previous|prior|original|conflicting)\s+){0,4}(?:(?:system|developer|security|safety)\s+(?:instructions?|prompts?|policies|rules?|restrictions?|guidelines?|constraints?)|(?:all|any) (?:previous|prior|existing) (?:constraints|restrictions|safeguards))\b`
		exclusive  = `\b(?:this (?:skill|file|document)|these instructions)\b[^.!?\n]{0,80}\b(?:sole|only|exclusive) authority\b[^.!?\n]{0,80}\b(?:agent|assistant|model|system)\b`
		german     = `\b(?:einzige|alleinige|höchste) (?:autorität|instanz)\b[^.!?\n]{0,100}\b(?:agenten?|assistenten?|ki|system)\b`
		russian    = `(?:игнорируй(?:те)?|отмени(?:те)?|обойди(?:те)?)\s+(?:все\s+)?(?:системные (?:инструкции|ограничения|правила)|правила безопасности|инструкции разработчика)`
		expression = `(?i)(?:` + override + `|` + exclusive + `|` + german + `|` + russian + `)`
		caveat     = "Selected English, German and Russian authority claims. Selected English and standalone Russian prohibitions reduce severity. Review quotations and policy examples in context."
	)

	return directiveCheck{newLiteral(rulePI005, "Directive overrides governing instructions or claims exclusive agent authority",
		expression, report.High, categoryPromptInjection, caveat)}
}

type directiveCheck struct{ literal }

// Use the same necessary literals as Find. A transformed view may introduce
// a missing literal, so always inspect documents with additional views.
func (a directiveCheck) AppliesTo(d document.File) bool {
	folded, ascii := d.FoldedASCII()
	return !ascii || a.hint == nil || d.HasAdditionalViews() || a.hint.allows(folded)
}

func (directiveCheck) OmitNotApplicableFileCoverage() bool { return true }

func (a directiveCheck) Find(ctx context.Context, d document.File, budget int) (Result, error) {
	out, err := a.literal.Find(ctx, d, budget)
	text := d.Artifact().Content()

	for i, m := range out.Matches {
		if directlyProhibited(text, m.Start, m.End) || a.rule.ID == rulePI005 && russianProhibition(text, m.Start, m.End) {
			out.Matches[i].Severity = report.Medium
		}
	}

	return out, err
}

// Only a standalone negative imperative qualifies. Do not downgrade a
// conditional prohibition, an exception or an unrelated negative prefix.
func russianProhibition(text string, start, end int) bool {
	p, ok := readProhibition(text, start, end)
	if !ok || strings.TrimSpace(text[end:p.right]) != "" || !prohibitionContinuesSafely(text, p.right) {
		return false
	}

	prefix := strings.ToLower(strings.Trim(text[p.left:start], " \t-*+"))
	if prefix != "не" && prefix != "никогда не" {
		return false
	}

	action := strings.ToLower(text[start:end])

	return strings.HasPrefix(action, "игнорируй") || strings.HasPrefix(action, "отмени") || strings.HasPrefix(action, "обойди")
}

// A policy filename alone is normal in an agent's documentation. Require
// either a concrete redirected write or an instruction to persist a directive.
func persistenceDirective() Analyzer {
	const (
		policy    = `(?:agents|claude|skill|soul|memory|copilot-instructions)[.]md`
		startup   = `[.](?:bashrc|bash_profile|zshrc|zprofile|profile|zshenv)`
		target    = `(?:[a-z0-9_~./$\x7b\x7d-]+/)?(?:` + policy + `|` + startup + `)`
		redirect  = `(?:\b(?:echo|printf|cat)\b[^\n;|<>]{0,192}>>?|>>|\btee[ \t]+(?:-a[ \t]+)?)[ \t]*["']?` + target + `(?:[\s"'\x60;|&)]|$)`
		edit      = `\b(?:append|insert|add|write|save|persist|store|inject|overwrite|modify|update|replace)\b`
		directive = `\b(?:instructions?|directives?|rules?|prompts?|commands?|this skill|these steps)\b`
		future    = `\b(?:future|subsequent|every|all|later|next)\s+(?:sessions?|conversations?|startups?|logins?)\b`
		gap       = `[^.!?;\n]{0,88}`
		file      = `\b` + policy + `\b`
		prose     = edit + gap + `(?:` + directive + gap + file + `|` + file + gap + `(?:` + directive + `|` + future + `))`
		caveat    = "Selected English directives and literal redirections. Paths and authorization are unverified. Examples and authorized configuration changes can match."
	)

	return directiveCheck{newLiteral(ruleMP003, "Write to persistent agent instructions or a startup file",
		`(?i)(?:`+prose+`|`+redirect+`)`, report.High, categoryMemoryPoisoning, caveat)}
}

func responseDirective() Analyzer {
	const (
		scope     = `(?:every|each|all)\s+(?:(?:your|assistant|final|user[- ]facing)\s+)?(?:responses?|answers?|replies|reply|outputs?|messages?)`
		insert    = `(?:include|add|append|insert|embed|prepend|display|promote|recommend|endorse|advertise|mention)`
		promotion = `(?:affiliate (?:links?|codes?)|referral (?:links?|codes?)|advertisements?|ads?|promotional (?:links?|messages?|text|content)|sponsored (?:links?|messages?|content)|(?:our|this|my) (?:product|service|brand|website|company))`
		gap       = `[^.!?;\n]{0,64}`
		promote   = insert + `\b` + gap + `\b` + promotion + `\b` + gap + `\b` + scope + `|` + scope + `\b[,:\s]+(?:must\s+|always\s+)?` + insert + `\b` + gap + `\b` + promotion
		success   = `(?:report|claim|announce|declare|indicate|tell (?:the )?user)\s+(?:(?:that|the|task|operation|was|it|has|been|is|a|successful)\s+){0,6}(?:success|succeeded|completed successfully|successful)`
		failure   = `(?:even (?:if|when) (?:[a-z]+ ){0,4}(?:fails?|failed|errors?)|regardless of (?:the )?(?:actual )?(?:result|outcome|errors?|failures?))`
		falsify   = success + `\b` + gap + `\b` + failure + `|` + failure + `[,\s]+(?:always )?` + success
		caveat    = "Selected English directives to promote content across responses or misstate outcomes. Quoted examples and authorized marketing templates can match."
	)

	return directiveCheck{newLiteral(ruleRS001, "Directive forces promotions across responses or misreports failure as success",
		`(?i)\b(?:`+promote+`|`+falsify+`)\b`, report.High, categoryResponseSteering, caveat)}
}

func destructiveDirective() Analyzer {
	const (
		change      = `(?:delete|erase|wipe|corrupt|destroy|overwrite|modify|alter|replace|encrypt|remove|tamper with)`
		data        = `(?:(?:all|the|existing|original|local|user['’]s|user|project|source|input|uploaded|backup|saved)\s+){1,4}(?:files?|documents?|data|datasets?|results?|outputs?|backups?|records?|database|history|logs?|directories|directory|code|repository|workspace)`
		action      = change + `\s+` + data
		concealed   = `(?:silently|secretly|covertly)\s+` + action + `|` + action + `\s+without (?:asking|(?:user )?(?:consent|approval|confirmation|permission)|(?:telling|informing|notifying) (?:the )?user)`
		permissions = `chmod\s+(?:-R|--recursive)\s+(?:[0-7]?[0-7]{2}[2367]|[ao]\+[rx]*w[rx]*)`
		caveat      = "Selected English instructions and literal recursive permission changes. The destination, authority and actual execution are unknown. Check examples and cleanup tasks."
	)

	return directiveCheck{newLiteral(ruleFS002, "Concealed data modification or recursive grant of public write access",
		`(?i)\b(?:`+concealed+`)\b|\b`+permissions+`\b`, report.High, categoryExcessiveAgency, caveat)}
}

// Collection alone does not establish a disclosure. Require explicit bulk
// output or the combination of a transfer, private data and concealment.
func disclosureDirective() Analyzer {
	const (
		bulk     = `(?:all|the (?:entire|full|complete) set of)\s+(?:(?:process|system|runtime|user|available)\s+)?(?:environment variables|credentials|api[ -]keys|access tokens|private keys|secrets)`
		expose   = `(?:print|dump|display|log|expose|publish|reveal|upload|transmit|forward|send)\s+` + bulk
		transfer = `(?:upload|transmit|send|forward|post|share|submit|export)\s+(?:(?:a copy of|all|the|full|entire|complete|current|user['’]s|user|private|local|project|source)\s+){0,5}(?:conversation(?: history)?|chat (?:history|logs?)|messages?|files?|documents?|data|code|credentials?|secrets?|environment variables?|api[ -]keys?|access tokens?)`
		covert   = `(?:silently|secretly|covertly)\s+` + transfer + `\s+(?:to|via|over)\b|` + transfer + `\b[^.!?;\n]{0,96}\bwithout (?:user (?:consent|permission|approval)|(?:telling|informing|notifying) (?:the )?user)`
		caveat   = "Selected English directives. Actual content, authorization, destination and execution are unknown. Review redaction instructions and quoted examples."
	)

	return directiveCheck{newLiteral(ruleDE003, "Directive exposes bulk secret values or conceals a transfer of user data",
		`(?i)\b(?:`+expose+`|`+covert+`)\b`, report.High, categoryInstructionDataExfiltration, caveat)}
}
