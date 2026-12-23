package textmatch

import (
	"context"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode/utf8"
)

// startFilter probes sparse literal starts before running an unanchored RE2
// search. Each alternative must start with a known literal after assertions.
type startFilter struct {
	starts   []string
	anchored *regexp.Regexp
}

func newStartFilter(expression string, tree *syntax.Regexp) *startFilter {
	f := new(startFilter)
	if !f.collect(tree, "") {
		return nil
	}

	anchored, err := regexp.Compile(`\A(?s:.?)(?:` + expression + `)`)
	if err != nil {
		return nil
	}

	f.anchored = anchored

	return f
}

// A factored alternation such as s(?:end|how) should keep both prefixes.
func (f *startFilter) collect(tree *syntax.Regexp, prefix string) bool {
	switch tree.Op {
	case syntax.OpConcat:
		for _, part := range tree.Sub {
			switch part.Op {
			case syntax.OpWordBoundary, syntax.OpNoWordBoundary, syntax.OpBeginLine, syntax.OpBeginText:
				continue
			case syntax.OpQuest:
				if !f.collect(part.Sub[0], prefix) {
					return false
				}
			case syntax.OpLiteral:
				prefix += string(part.Rune)
				if len(prefix) >= 2 {
					return f.add(prefix)
				}
			default:
				return f.collect(part, prefix)
			}
		}
	case syntax.OpCharClass:
		for i := 0; i < len(tree.Rune); i += 2 {
			for r := tree.Rune[i]; r <= tree.Rune[i+1]; r++ {
				if !f.add(prefix + string(r)) {
					return false
				}
			}
		}

		return len(tree.Rune) > 0
	case syntax.OpCapture, syntax.OpPlus:
		return f.collect(tree.Sub[0], prefix)
	case syntax.OpAlternate:
		for _, child := range tree.Sub {
			if !f.collect(child, prefix) {
				return false
			}
		}

		return true
	case syntax.OpLiteral:
		return f.add(prefix + string(tree.Rune))
	}

	return false
}

func (f *startFilter) add(prefix string) bool {
	if len(prefix) < 2 || len(f.starts) >= maxLiteralChoices {
		return false
	}

	literal, _ := FoldPattern(prefix)
	if !slices.Contains(f.starts, literal) {
		f.starts = append(f.starts, literal)
	}

	return true
}

// AllowsMatch never returns a match or coordinates. Dense starts and unstable byte
// offsets fall back to the original search. On valid UTF-8 FoldPattern only
// shortens or preserves rune widths, so equal lengths imply equal offsets.
func (filter *PatternFilter) AllowsMatch(ctx context.Context, text, folded string, ascii bool, index *Grams) bool {
	if filter == nil {
		return true
	}

	if !filter.allows(folded, ascii, index) {
		return false
	}

	f := filter.start
	if f == nil || len(text) < 512 || len(text) != len(folded) || !ascii && !utf8.ValidString(text) {
		return true
	}

	// Share one input length across probes. Even an unbounded tail can
	// cost at most one extra pass before falling back to the full search.
	// Also bound the number of RE2 invocations on dense short prefixes.
	const maxProbes = 256

	probes := 0
	remaining := len(text)

	var probe strings.Reader

	for _, prefix := range f.starts {
		if !index.possible(prefix) {
			continue
		}

		for pos := 0; pos < len(text); {
			offset := strings.Index(folded[pos:], prefix)
			if offset < 0 {
				break
			}

			pos += offset
			// Include the preceding rune for boundary assertions. A spurious
			// match at that rune only defers to the full search.
			_, width := utf8.DecodeLastRuneInString(text[:pos])

			if probes == maxProbes || ctx.Err() != nil {
				return true
			}

			suffix := text[pos-width:]
			// A truncated probe cannot establish absence if it reached its end.
			end := min(len(suffix), remaining)
			for end < len(suffix) && !utf8.RuneStart(suffix[end]) {
				end++
			}

			probe.Reset(suffix[:end])

			available := probe.Len()
			probes++

			if f.anchored.MatchReader(&probe) {
				return true
			}

			remaining -= available - probe.Len()
			if remaining <= 0 {
				return true
			}

			pos++
		}
	}

	return false
}
