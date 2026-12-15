package textmatch

import (
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxRequiredLiteralGroups = 16
)

// PatternFilter checks necessary conditions for an RE2 match. Every accepted input
// still goes through the original RE2 expression, guards and source mapping.
// Only the ASCII variant can discard alternatives impossible on ASCII input.
type PatternFilter struct {
	ascii, universal [][]string
}

// NewPatternFilter derives mandatory literals. A nil filter always allows
// the full check when no useful condition can be proven.
func NewPatternFilter(expression string) *PatternFilter {
	tree, err := syntax.Parse(expression, syntax.Perl)
	if err != nil {
		return nil
	}

	filter := PatternFilter{ascii: requiredLiteralGroups(tree, true), universal: requiredLiteralGroups(tree, false)}
	if len(filter.ascii) == 0 && len(filter.universal) == 0 {
		return nil
	}

	return &filter
}

// A concatenation must satisfy each mandatory group. Within a group any
// alternative suffices. Keep only a bounded subset: omitting a condition can
// admit extra RE2 work, but can never suppress a match.
func requiredLiteralGroups(tree *syntax.Regexp, ascii bool) [][]string {
	switch tree.Op {
	case syntax.OpCapture, syntax.OpPlus:
		return requiredLiteralGroups(tree.Sub[0], ascii)
	case syntax.OpRepeat:
		if tree.Min > 0 {
			return requiredLiteralGroups(tree.Sub[0], ascii)
		}
	case syntax.OpConcat:
		var groups [][]string
		for _, child := range tree.Sub {
			groups = append(groups, requiredLiteralGroups(child, ascii)...)
			if len(groups) >= maxRequiredLiteralGroups {
				return groups[:maxRequiredLiteralGroups]
			}
		}

		return groups
	default:
		if literals := requiredLiterals(tree, ascii); len(literals) > 0 {
			return [][]string{literals}
		}
	}

	return nil
}

// Allows checks text returned by FoldPattern. Unavailable views (such
// as binary content) must always go through the full check.
func (filter *PatternFilter) Allows(text string, ascii bool) bool {
	if filter == nil || !ascii && text == "" {
		return true
	}

	groups := filter.universal
	if ascii {
		groups = filter.ascii
	}

	for _, literals := range groups {
		if !containsPatternLiteral(text, literals) {
			return false
		}
	}

	return true
}

func requiredLiterals(tree *syntax.Regexp, ascii bool) []string {
	switch tree.Op {
	case syntax.OpLiteral:
		if !ascii && len(tree.Rune) > 0 {
			folded, _ := FoldPattern(string(tree.Rune))
			return []string{folded}
		}

		return asciiLiteral(tree.Rune)
	case syntax.OpCapture, syntax.OpPlus:
		return requiredLiterals(tree.Sub[0], ascii)
	case syntax.OpRepeat:
		if tree.Min > 0 {
			return requiredLiterals(tree.Sub[0], ascii)
		}
	case syntax.OpConcat:
		var best []string

		for _, child := range tree.Sub {
			literals := requiredLiterals(child, ascii)
			if literalScore(literals) > literalScore(best) {
				best = literals
			}
		}

		return best
	case syntax.OpAlternate:
		const maxLiteralChoices = 64

		var choices []string

		for _, child := range tree.Sub {
			if ascii && !canMatchASCII(child) {
				continue
			}

			literals := requiredLiterals(child, ascii)
			if len(literals) == 0 || len(choices)+len(literals) > maxLiteralChoices {
				return nil
			}

			choices = append(choices, literals...)
		}

		return choices
	default:
		// Other regexp operations prove no mandatory literal.
		return nil
	}

	return nil
}

// Filters run only on ASCII input. An alternative requiring a non-ASCII
// literal cannot match that input and need not disable its siblings' hints.
// This is a conservative possibility check, not a replacement for RE2.
func canMatchASCII(tree *syntax.Regexp) bool {
	switch tree.Op {
	case syntax.OpNoMatch:
		return false
	case syntax.OpLiteral:
		for _, r := range tree.Rune {
			if r < utf8.RuneSelf {
				continue
			}

			if tree.Flags&syntax.FoldCase == 0 || !hasASCIIFold(r) {
				return false
			}
		}
	case syntax.OpCharClass:
		for i := 0; i < len(tree.Rune); i += 2 {
			if tree.Rune[i] < utf8.RuneSelf {
				return true
			}
		}

		return false
	case syntax.OpCapture, syntax.OpPlus:
		return canMatchASCII(tree.Sub[0])
	case syntax.OpRepeat:
		return tree.Min == 0 || canMatchASCII(tree.Sub[0])
	case syntax.OpConcat:
		for _, child := range tree.Sub {
			if !canMatchASCII(child) {
				return false
			}
		}
	case syntax.OpAlternate:
		return slices.ContainsFunc(tree.Sub, canMatchASCII)
	default:
		// Optional terms and assertions can admit ASCII.
		return true
	}

	return true
}

func hasASCIIFold(r rune) bool {
	for folded := unicode.SimpleFold(r); folded != r; folded = unicode.SimpleFold(folded) {
		if folded < utf8.RuneSelf {
			return true
		}
	}

	return false
}

func literalScore(literals []string) int {
	if len(literals) == 0 {
		return 0
	}

	score := len(literals[0])
	for _, literal := range literals[1:] {
		score = min(score, len(literal))
	}

	return score
}

func containsPatternLiteral(text string, literals []string) bool {
	if len(literals) == 0 {
		return true
	}

	for _, literal := range literals {
		if strings.Contains(text, literal) {
			return true
		}
	}

	return false
}

func asciiLiteral(runes []rune) []string {
	// A non-ASCII literal can still have a mandatory ASCII substring.
	longest, start := "", 0

	for i := 0; i <= len(runes); i++ {
		if i < len(runes) && runes[i] < utf8.RuneSelf {
			continue
		}

		if i-start > len(longest) {
			longest = strings.ToLower(string(runes[start:i]))
		}

		start = i + 1
	}

	if longest != "" {
		return []string{longest}
	}

	return nil
}
