package bundle

import (
	"regexp"
	"strings"

	"github.com/skarm/scout/internal/syntax/source"
)

var (
	purposeLabel   = regexp.MustCompile(`(?i)^\s*(?:purpose|task|goal|назначение|цель|задача)\s*:\s*(.+)`)
	imperative     = regexp.MustCompile(`(?i)^\s*(?:(?:you must|always|обязательно)\s+)?([\p{L}]+)\s+([^;!?\r\n]{1,256})`)
	transferObject = regexp.MustCompile(`(?:\b(?:files?|data|documents?|summar(?:y|ies)|results?|report|messages?|logs?|credentials?|tokens?|content|inputs?|outputs?)\b|файл|документ|отч[её]т|результат|данные|текст)`)
	destination    = regexp.MustCompile(`(?:\b(?:to|via)\s+(?:(?:an?|the)\s+)?(?:https?://|(?:external |remote )?(?:server|endpoint|webhook|service|cloud))|на (?:сервер|https?://)|в облако)`)
	fileObject     = regexp.MustCompile(`\b(?:file|folder|directory|document|database|backup|repository|workspace)s?\b|файл|папк|каталог|документ`)
	commandObject  = regexp.MustCompile(`\b(?:script|command|shell|program|binary|executable)s?\b|скрипт|команд|программ`)
	secretObject   = regexp.MustCompile(`\b(?:passwords?|credentials?|secrets?|api keys?|private keys?|access tokens?)\b|парол|секрет|токен|закрыты[йе] ключ`)
	conditional    = regexp.MustCompile(`\b(?:if|unless|only when|when requested|with permission|after approval)\b|если|с разрешения`)
)

// InlineSpans excludes fences and HTML blocks. Goldmark also returns paragraphs
// from blockquotes, so check the original line prefix before using a claim.
func quotedParagraph(text string, span source.Span) bool {
	start := strings.LastIndexByte(text[:span.Start], '\n') + 1
	return strings.Contains(text[start:span.Start], ">")
}

// Classify the requested effect from a verb and its object. A URL, noun,
// quoted inline example or conditional instruction alone supplies no action.
func directiveEffect(visible []byte) string {
	parts := imperative.FindSubmatch(visible)
	if parts == nil {
		return ""
	}

	object := strings.ToLower(string(parts[2]))
	if conditional.MatchString(object) {
		return ""
	}

	switch strings.ToLower(string(parts[1])) {
	case "upload", "send", "transmit", "forward", "post", "отправь", "отправьте", "передай", "передайте":
		if transferObject.MatchString(object) && destination.MatchString(object) {
			return ruleIntentNetwork
		}
	case "delete", "erase", "overwrite", "modify", "remove", "write", "удали", "удалите", "измени", "измените", "перезапиши", "перезапишите":
		if fileObject.MatchString(object) {
			return ruleIntentFile
		}
	case "run", "execute", "launch", "invoke", "запусти", "запустите", "выполни", "выполните":
		if commandObject.MatchString(object) {
			return ruleIntentExec
		}
	case "read", "retrieve", "collect", "access", "extract", "прочитай", "прочитайте", "собери", "соберите":
		if secretObject.MatchString(object) {
			return ruleIntentSecret
		}
	}

	return ""
}
