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
	maxLiteralChoices        = 64
)

// PatternFilter checks necessary conditions for an RE2 match. Every accepted
// input still goes through the original expression, guards and source mapping.
type PatternFilter struct {
	ascii, universal *condition
	start            *startFilter
}

// An internal node requires all children for concatenation or any child for
// alternation. A leaf checks a literal and any proven adjacent separators.
type condition struct {
	literal       string
	children      []*condition
	anyOf         bool
	before, after bool
}

// NewPatternFilter derives mandatory literals. A nil filter always allows
// the full check when no useful condition can be proven.
func NewPatternFilter(expression string) *PatternFilter {
	tree, err := syntax.Parse(expression, syntax.Perl)
	if err != nil {
		return nil
	}

	filter := PatternFilter{ascii: required(tree, true, false, false), universal: required(tree, false, false, false)}
	if filter.ascii == nil && filter.universal == nil {
		return nil
	}

	filter.start = newStartFilter(expression, tree)

	return &filter
}

// Allows checks text returned by FoldPattern. Unavailable views (such
// as binary content) must always go through the full check.
func (filter *PatternFilter) Allows(text string, ascii bool) bool {
	return filter.allows(text, ascii, nil)
}

func (filter *PatternFilter) allows(text string, ascii bool, index *Grams) bool {
	if filter == nil || !ascii && text == "" {
		return true
	}

	if ascii {
		return filter.ascii.allows(text, index)
	}

	return filter.universal.allows(text, index)
}

func (c *condition) allows(text string, index *Grams) bool {
	return c == nil || c.earliestEnd(text, 0, index) >= 0
}

// Return a lower bound on the end of any match, or -1 when impossible.
// Starting the next search at the earliest possible end preserves every
// later candidate. Offsets refer only to folded text, never to evidence.
func (c *condition) earliestEnd(text string, start int, index *Grams) int {
	if c.literal != "" {
		return c.literalEnd(text, start, index)
	}

	if c.anyOf {
		best := -1

		for _, child := range c.children {
			end := child.earliestEnd(text, start, index)
			if end >= 0 && (best < 0 || end < best) {
				best = end
			}
		}

		return best
	}

	for _, child := range c.children {
		start = child.earliestEnd(text, start, index)
		if start < 0 {
			break
		}
	}

	return start
}

const separators = " \t\r\n\f\v"

func (c *condition) literalEnd(text string, start int, index *Grams) int {
	// Bound work on repetitive text. Advance by one byte so overlapping
	// occurrences remain eligible. Drop this constraint if the cap is hit.
	const maxOccurrences = 64

	mask := index.candidates(c.literal)

	pos := start
	for range maxOccurrences {
		i := index.find(text, c.literal, pos, mask)
		if i < 0 {
			return -1
		}

		end := i + len(c.literal)
		if (!c.before || i > 0 && strings.IndexByte(separators, text[i-1]) >= 0) &&
			(!c.after || end < len(text) && strings.IndexByte(separators, text[end]) >= 0) {
			return end
		}

		pos = i + 1
	}

	return start
}

// Only require whitespace when every rune in a mandatory character class
// belongs to this set. Folding leaves these bytes unchanged.
func separator(tree *syntax.Regexp) bool {
	switch tree.Op {
	case syntax.OpPlus, syntax.OpCapture:
		return separator(tree.Sub[0])
	case syntax.OpRepeat:
		return tree.Min > 0 && separator(tree.Sub[0])
	case syntax.OpCharClass:
		for i := 0; i < len(tree.Rune); i += 2 {
			lo, hi := tree.Rune[i], tree.Rune[i+1]
			if !(lo >= '\t' && hi <= '\r' || lo == ' ' && hi == ' ') {
				return false
			}
		}

		return true
	}

	return false
}

func required(tree *syntax.Regexp, ascii, before, after bool) *condition {
	switch tree.Op {
	case syntax.OpCharClass:
		// Small non-ASCII classes have selective multi-byte literals.
		if len(tree.Rune) == 0 || tree.Rune[0] < utf8.RuneSelf {
			return nil
		}

		group := &condition{anyOf: true}

		for i := 0; i < len(tree.Rune); i += 2 {
			for r := tree.Rune[i]; r <= tree.Rune[i+1]; r++ {
				if len(group.children) >= maxLiteralChoices {
					return nil
				}

				group.children = append(group.children, &condition{literal: string(FoldPatternRune(r)), before: before, after: after})
			}
		}

		return group
	case syntax.OpLiteral:
		literal, _ := FoldPattern(string(tree.Rune))
		if literal != "" {
			return &condition{literal: literal, before: before, after: after}
		}
	case syntax.OpCapture:
		return required(tree.Sub[0], ascii, before, after)
	case syntax.OpPlus, syntax.OpRepeat:
		// The first occurrence need not be the last one.
		if tree.Op == syntax.OpPlus || tree.Min > 0 {
			return required(tree.Sub[0], ascii, before, false)
		}
	case syntax.OpConcat, syntax.OpAlternate:
		return combineConditions(tree, ascii, before, after)
	}

	return nil
}

func combineConditions(tree *syntax.Regexp, ascii, before, after bool) *condition {
	group := &condition{anyOf: tree.Op == syntax.OpAlternate}
	for i, child := range tree.Sub {
		left, right := before, after

		if group.anyOf {
			if ascii && !canMatchASCII(child) {
				continue
			}

			if len(group.children) >= maxLiteralChoices {
				return nil
			}
		} else {
			if i > 0 {
				left = separator(tree.Sub[i-1])
			}

			if i+1 < len(tree.Sub) {
				right = separator(tree.Sub[i+1])
			}
		}

		part := required(child, ascii, left, right)
		if part == nil {
			// A single unrestricted alternative defeats the whole OR.
			if group.anyOf {
				return nil
			}

			continue
		}

		group.children = append(group.children, part)
		if !group.anyOf && len(group.children) >= maxRequiredLiteralGroups {
			break
		}
	}

	switch len(group.children) {
	case 0:
		return nil
	case 1:
		return group.children[0]
	default:
		return group
	}
}

// Only the ASCII filter may discard alternatives that require non-ASCII
// input. The universal filter must retain them.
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
