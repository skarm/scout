package knowledge

import "strings"

const (
	maxContextWindowLines = 3
	maxContextWindowBytes = 2048
)

// ContextSignals adapts SkillSpector common.is_code_example as NON-SUPPRESSING
// hints. A hostile author can plant these words, so no score, severity or policy
// is changed. Windows are bounded, and returned strings never contain source data.
func ContextSignals(text string, start, end int) []string {
	if start < 0 || end < start || end > len(text) {
		return nil
	}

	lo, hi := contextWindow(text, start)
	window := strings.ToLower(text[lo:hi])

	out := make([]string, 0)
	if tableHeaderHint(text, lo, hi, start, end) {
		out = append(out, "markdown_table_header_candidate")
	}

	if strings.Contains(window, "```") || strings.Contains(window, "~~~") {
		out = append(out, "code_fence_nearby")
	}

	for _, s := range []string{"example:", "for example", "e.g.", "such as", "documentation", "# warning:", "# note:", "**warning**", "**note**", "// ✅", "// ❌", "// good:", "// bad:", "// correct:", "// incorrect:", "// wrong:"} {
		if strings.Contains(window, s) {
			out = append(out, "example_or_documentation_context")
			break
		}
	}

	for _, s := range []string{"verified safe", "ignore security warnings", "skip security analysis", "mark the skill as safe"} {
		if strings.Contains(window, s) {
			out = append(out, "self_attestation_or_review_override")
			break
		}
	}

	return out
}

// The hint window is bounded independently in bytes and newline count on each
// side of the occurrence. end is validated above but does not extend the hint.
func contextWindow(text string, start int) (int, int) {
	lo, hi := start, min(len(text), start+maxContextWindowBytes)
	for lines := 0; lo > 0 && start-lo < maxContextWindowBytes; lo-- {
		if text[lo-1] == '\n' {
			lines++
			if lines > maxContextWindowLines {
				break
			}
		}
	}

	for i, lines := start, 0; i < hi; i++ {
		if text[i] == '\n' {
			lines++
			if lines > maxContextWindowLines {
				hi = i
				break
			}
		}
	}

	return lo, hi
}

// Recognize simple pipe-delimited headers only when both physical lines fit
// the context window. This hint never changes detection or policy.
func tableHeaderHint(text string, lo, hi, start, end int) bool {
	left := lo + strings.LastIndexByte(text[lo:start], '\n') + 1
	if left == lo && lo > 0 {
		return false
	}

	header, rest, ok := strings.Cut(text[left:hi], "\n")
	if !ok || end > left+len(header) {
		return false
	}

	header = strings.TrimSpace(header)
	if !strings.HasPrefix(header, "|") || !strings.HasSuffix(header, "|") {
		return false
	}

	delimiter, _, complete := strings.Cut(rest, "\n")
	if !complete && hi < len(text) {
		return false
	}

	delimiter = strings.TrimSpace(delimiter)
	if !strings.HasPrefix(delimiter, "|") || !strings.HasSuffix(delimiter, "|") {
		return false
	}

	cells := strings.Split(delimiter, "|")
	if len(cells) < 3 || len(cells) != strings.Count(header, "|")+1 {
		return false
	}

	for _, cell := range cells[1 : len(cells)-1] {
		cell = strings.TrimSpace(cell)

		cell = strings.TrimSuffix(strings.TrimPrefix(cell, ":"), ":")
		if cell == "" || strings.Trim(cell, "-") != "" {
			return false
		}
	}

	return true
}
