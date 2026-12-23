package analyzer

import (
	"slices"

	"github.com/skarm/scout/internal/textmatch"
)

// PatternFamilyForTest exposes immutable catalog inputs to the independent test oracle.
type PatternFamilyForTest struct {
	ID          string
	Expressions []string
	Example     string
}

func PatternFamiliesForTest() []PatternFamilyForTest {
	out := make([]PatternFamilyForTest, 0, len(families))
	for _, family := range families {
		out = append(out, PatternFamilyForTest{
			ID:          family.id,
			Expressions: slices.Clone(family.expressions),
			Example:     family.example,
		})
	}
	return out
}

func PatternPrefilterAllowsForTest(expression, text string) bool {
	folded, ascii := textmatch.FoldPattern(text)
	return textmatch.NewPatternFilter(expression).Allows(folded, ascii)
}

// LiteralRulesForTest retains the prefilter-free matcher as an independent
// observation oracle for budgets, guards and transformed source coordinates.
func LiteralRulesForTest(filtered bool) []Analyzer {
	var out []Analyzer
	for _, a := range NewCatalog(Selection{}).Analyzers() {
		if value, ok := a.(literal); ok {
			if !filtered {
				value.hint = nil
			}
			out = append(out, value)
		}
	}
	return out
}

// WithoutPatternHintsForTest retains the original rule adapter and guards
// while forcing both primary and supplementary searches through RE2.
func (a familyAnalyzer) WithoutPatternHintsForTest() Analyzer {
	a.patternHints = nil
	a.supplementHint = nil
	if adapt := patternPolicies[a.spec.id].adapter; adapt != nil {
		return adapt(a)
	}
	return a
}
