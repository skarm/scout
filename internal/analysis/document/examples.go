package document

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/skarm/scout/internal/syntax/source"
)

// CommonMark type 7 includes attribute-free instruction delimiters as
// well as inline HTML. Never accept executable or embedded HTML elements.
func sectionName(name string) bool {
	if name == "" || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz_") != "" {
		return false
	}

	switch name {
	case "script", "style", "iframe", "embed", "object", "canvas", "template", "svg", "math", "link", "img", "audio", "video", "form", "input", "button", "textarea", "select", "a", "span", "code", "pre", "title", "meta", "noscript", "source", "picture", "applet":
		return false
	}

	return true
}

// Recognize standalone web references and wrapped paragraphs. Ambiguous
// short or syntactically active lines still require a language parser.
func indentedProse(text string) bool {
	text = strings.TrimSpace(text)
	last := text[strings.LastIndexByte(text, '\n')+1:]
	address := strings.TrimSpace(last)

	endpoint, err := url.Parse(address)
	if err == nil && !strings.ContainsFunc(address, unicode.IsSpace) && !strings.ContainsAny(last, ";&|$<>") && (endpoint.Scheme == "http" || endpoint.Scheme == "https") && endpoint.Hostname() != "" {
		title := strings.TrimSpace(strings.TrimSuffix(text, last))
		return title == "" || startsSentence(title) && proseLines(title)
	}

	// A wrapped paragraph needs sentence boundaries, not just a final dot.
	return startsSentence(text) && strings.Contains(text, "\n") && strings.Contains(text, ". ") && strings.HasSuffix(text, ".") && proseLines(text)
}

func startsSentence(text string) bool {
	first, _ := utf8.DecodeRuneInString(text)
	return unicode.IsUpper(first) || unicode.IsTitle(first)
}

// An unlabelled fence needs positive Markdown structure and prose.
// A comment followed by a command is not sufficient.
func markdownExample(text string, hasList bool) bool {
	if !proseLines(text) {
		return false
	}

	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if hasList {
			marker, body, ok := strings.Cut(line, " ")
			if ok && (marker == "-" || marker == "*" || marker == "+" || orderedMarker(marker)) {
				if len(strings.Fields(body)) == 0 {
					return false
				}

				continue
			}
		}

		if strings.HasPrefix(line, "**") && strings.Contains(line[2:], "**") {
			continue
		}

		if !startsSentence(strings.TrimLeft(line, "*_")) || !strings.ContainsRune(".:!?。！？：", lastPunctuation(line)) {
			return false
		}
	}

	return true
}

func orderedMarker(marker string) bool {
	if len(marker) < 2 || len(marker) > 10 || !strings.ContainsAny(marker[len(marker)-1:], ".)") {
		return false
	}

	label := marker[:len(marker)-1]

	return strings.Trim(label, "0123456789") == "" || len(label) == 1 && strings.HasSuffix(marker, ")") && unicode.IsLetter(rune(label[0]))
}

func lastPunctuation(line string) rune {
	r, _ := utf8.DecodeLastRuneInString(strings.TrimRight(line, "*_"))
	return r
}

func proseLines(text string) bool {
	prose := false

	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.ContainsAny(line, "$<>;&|{}\\=") {
			return false
		}

		for i := range line {
			if line[i] == '(' && i > 0 && line[i-1] != ' ' {
				return false
			}
		}

		// Standalone punctuation is an operand, not a sentence ending.
		words := strings.Fields(line)
		if len(words) < 2 || strings.Trim(words[len(words)-1], ".:!?。！？：") == "" {
			return false
		}

		prose = true
	}

	return prose
}

// Diagrams and labelled path listings have a distinct grammar on every
// line. Any extra command or shell syntax invalidates the whole listing.
func structuredExample(text string) bool {
	first, rest, ok := strings.Cut(strings.TrimSpace(text), "\n")
	if !ok || strings.ContainsAny(text, "`$<>;&|{}\\") {
		return false
	}

	tree := strings.HasSuffix(first, "/") && !strings.ContainsFunc(first, unicode.IsSpace)
	if !tree && (!strings.HasSuffix(first, ":") || !startsSentence(first) || !proseLines(first)) {
		return false
	}

	for line := range strings.SplitSeq(rest, "\n") {
		line = strings.TrimSpace(line)
		if tree {
			line = strings.TrimLeft(line, " │")
			if !strings.HasPrefix(line, "├── ") && !strings.HasPrefix(line, "└── ") {
				return false
			}
		} else if !strings.HasPrefix(line, "/") || strings.ContainsFunc(line, unicode.IsSpace) {
			return false
		}
	}

	return true
}

// Convert a trailing documentation metavariable into a quoted shell word.
// Never reinterpret a paired redirection or a compound command.
func shellExample(v source.View) (source.View, bool) {
	text := strings.TrimSpace(v.Text())

	before, last, ok := strings.Cut(text, " <")
	if !ok || !strings.HasSuffix(last, ">") || strings.ContainsAny(before, "\n\r<>;&|`$\\\"'") {
		return v, false
	}

	name := strings.TrimSuffix(last, ">")

	first, _ := utf8.DecodeRuneInString(name)
	if !unicode.IsLetter(first) || strings.ContainsFunc(name, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("/_-.", r)
	}) {
		return v, false
	}

	at := strings.Index(v.Text(), " <") + 1

	mapped, err := v.Replace([]source.Replacement{{Span: source.Span{Start: at, End: at + len(last) + 1}, Text: "'<" + name + ">'"}})
	if err != nil {
		return v, false
	}

	return mapped, true
}
