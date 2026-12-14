package skillworkflow

import (
	"regexp"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/artifactpath"
	"github.com/skarm/scout/internal/syntax/source"
)

var (
	skillInlineMarkup = regexp.MustCompile("<!--[\\s\\S]*?(?:-->|$)|</?[A-Za-z][A-Za-z0-9:-]*(?:[^<>\"']|\"[^\"]*\"|'[^']*')*>|(`+)")
	skillBackticks    = regexp.MustCompile("`+")
	skillMarkdownLink = regexp.MustCompile(`\[[^\[\]\r\n]*\]\(([^\s()]+)\)`)
)

type skillPathReference struct {
	start, end         int
	pathStart, pathEnd int
	link               bool
	ignored            bool
}

// Reference is a local Markdown link or inline code path in original coordinates.
type Reference struct {
	source.Span
	Path string
}

// References preserves source order for the semantic context budget.
func References(text string, spans []source.Span) []Reference {
	var refs []Reference

	for _, span := range spans {
		_, block := VisibleParagraph(text, span)
		refs = append(refs, block...)
	}

	return refs
}

// VisibleParagraph masks code, links and comments without shifting prose offsets.
func VisibleParagraph(text string, span source.Span) ([]byte, []Reference) {
	block := text[span.Start:span.End]
	visible := []byte(block)

	var refs []Reference

	for _, ref := range skillBlockReferences(visible) {
		maskSkillMarkup(visible[ref.start:ref.end])

		if name := skillIntentPath(block, ref); name != "" {
			refs = append(refs, Reference{Span: source.Span{Start: span.Start + ref.start, End: span.Start + ref.end}, Path: name})
		}
	}

	return visible, refs
}

func skillIntentPath(text string, reference skillPathReference) string {
	name := text[reference.pathStart:reference.pathEnd]
	if reference.link {
		name, _, _ = strings.Cut(name, "#")
	}

	name = strings.TrimPrefix(name, "./")
	if strings.ContainsAny(name, " \t\r\n`\\:%?#<>&[]()") || artifactpath.Validate(name, 1024, 32) != nil {
		return ""
	}

	return name
}

// Work on one Markdown block at a time so delimiters cannot pair across blocks.
// Masking inline constructs preserves original offsets.
func skillBlockReferences(visible []byte) []skillPathReference {
	refs := maskSkillInline(visible)
	refs = append(refs, skillImageLabels(visible)...)

	for _, m := range skillMarkdownLink.FindAllSubmatchIndex(visible, -1) {
		ignored := escapedSkillMarkup(visible, m[0]) || skillImageLabel(visible, m[0])
		refs = append(refs, skillPathReference{start: m[0], end: m[1], pathStart: m[2], pathEnd: m[3], link: true, ignored: ignored})
	}

	slices.SortFunc(refs, func(a, b skillPathReference) int { return a.start - b.start })

	var linkEnd int

	selected := refs[:0]
	for _, ref := range refs {
		if ref.start < linkEnd {
			continue
		}

		if ref.link {
			linkEnd = ref.end
		}

		if !ref.ignored {
			selected = append(selected, ref)
		}
	}

	return selected
}

// Suppress code spans in image descriptions independently of the destination
// syntax, including reference-style images and images with a title.
func skillImageLabels(visible []byte) []skillPathReference {
	var refs []skillPathReference

	var brackets []int

	for i, b := range visible {
		switch {
		case b == '[' && !escapedSkillMarkup(visible, i):
			brackets = append(brackets, i)
		case b == ']' && len(brackets) > 0 && !escapedSkillMarkup(visible, i):
			last := len(brackets) - 1
			start := brackets[last]
			brackets = brackets[:last]

			if skillImageLabel(visible, start) {
				refs = append(refs, skillPathReference{start: start - 1, end: i + 1, link: true, ignored: true})
			}
		}
	}

	return refs
}

func skillImageLabel(visible []byte, start int) bool {
	return start > 0 && visible[start-1] == '!' && !escapedSkillMarkup(visible, start-1)
}

func maskSkillInline(visible []byte) []skillPathReference {
	closers := skillCodeClosers(visible)

	var refs []skillPathReference

	for pos := 0; pos < len(visible); {
		m := skillInlineMarkup.FindSubmatchIndex(visible[pos:])
		if m == nil {
			break
		}

		start, end := pos+m[0], pos+m[1]
		pos = end

		if escapedSkillMarkup(visible, start) {
			continue
		}

		if m[2] >= 0 {
			closingStart, ok := closers[start]
			if !ok {
				continue
			}

			pos = closingStart + end - start
			refs = append(refs, skillPathReference{start: start, end: pos, pathStart: end, pathEnd: closingStart})
		}

		maskSkillMarkup(visible[start:pos])
	}

	return refs
}

// Index the next delimiter run of the same width in the current Markdown block.
func skillCodeClosers(visible []byte) map[int]int {
	runs := skillBackticks.FindAllIndex(visible, -1)
	nextByWidth := map[int]int{}
	closers := make(map[int]int, len(runs))

	for i := len(runs) - 1; i >= 0; i-- {
		start, end := runs[i][0], runs[i][1]
		width := end - start

		if next, ok := nextByWidth[width]; ok {
			closers[start] = next
		}

		nextByWidth[width] = start
	}

	return closers
}

func maskSkillMarkup(visible []byte) {
	for i, b := range visible {
		if b != '\r' && b != '\n' {
			visible[i] = ' '
		}
	}
}

func escapedSkillMarkup(text []byte, start int) bool {
	pos := start
	for pos > 0 && text[pos-1] == '\\' {
		pos--
	}

	return (start-pos)%2 != 0
}
