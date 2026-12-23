package signatures

import (
	"cmp"
	"slices"

	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

// MergeView maps one independent condition at a time. Never combine witnesses
// across transformations or allow a weaker projection to replace raw evidence.
func MergeView(dst *Outcome, projected Outcome, view source.View, kind string) {
	if projected.Status != report.OutcomeCompleted || projected.Truncated {
		if projected.Status != report.OutcomeCompleted {
			MarkIncomplete(dst, "yara_view_"+projected.Status)
		}

		for _, reason := range projected.LimitReasons {
			MarkIncomplete(dst, reason)
		}

		dst.Truncated = dst.Truncated || projected.Truncated
	}

	for _, m := range projected.Matches {
		mapped, ok := mapEvidence(view, m.Spans)
		if !ok {
			MarkIncomplete(dst, "yara_view_mapping")
			continue
		}

		m.Spans = mapped
		m.View = kind
		retainMapped(dst, m)
	}
}

func mapEvidence(view source.View, spans []Span) ([]Span, bool) {
	var mapped []Span

	for _, s := range spans {
		loc, err := view.Original(source.Span{Start: s.Start, End: s.End})
		if err != nil || loc.End <= loc.Start {
			return nil, false
		}

		orig := Span{Role: s.Role, Start: loc.Start, End: loc.End}
		if !slices.Contains(mapped, orig) {
			mapped = append(mapped, orig)
		}
	}

	return mapped, len(mapped) > 0
}

// EffectiveSeverity applies the same category defaults as the finding catalog.
// Explicit tiers have already been checked against Scout-owned rule policy.
func EffectiveSeverity(m Match) report.Severity {
	if m.Severity != "" {
		return m.Severity
	}

	if m.Category == "unknown" {
		return report.Medium
	}

	return report.High
}

func compareMatches(a, b Match) int {
	if diff := EffectiveSeverity(b).Rank() - EffectiveSeverity(a).Rank(); diff != 0 {
		return diff
	}

	if a.ConditionOnly != b.ConditionOnly {
		if a.ConditionOnly {
			return 1
		}

		return -1
	}

	return cmp.Or(cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Spans[0].Start, b.Spans[0].Start), cmp.Compare(a.Spans[0].End, b.Spans[0].End), cmp.Compare(a.View, b.View))
}

func retainBest(best []Match, m Match) ([]Match, bool) {
	pos, _ := slices.BinarySearchFunc(best, m, compareMatches)

	dropped := len(best) == maxSignatureMatches
	if dropped {
		if pos == len(best) {
			return best, true
		}

		best = best[:len(best)-1]
	}

	return slices.Insert(best, pos, m), dropped
}

func retainMapped(dst *Outcome, m Match) {
	// Findings use the primary source location for identity. Keep separate
	// occurrences and coalesce repeated projections of the same evidence.
	for i, raw := range dst.Matches {
		if raw.Rule != m.Rule || raw.Spans[0] != m.Spans[0] {
			continue
		}

		if EffectiveSeverity(m).Rank() > EffectiveSeverity(raw).Rank() {
			dst.Matches = slices.Delete(dst.Matches, i, i+1)
			break
		}

		return
	}

	var dropped bool

	dst.Matches, dropped = retainBest(dst.Matches, m)
	if dropped {
		dst.Truncated = true
		MarkIncomplete(dst, "yara_rule_limit")
	}
}

func MarkIncomplete(out *Outcome, reason string) {
	if out.Status == report.OutcomeCompleted {
		out.Status = report.OutcomePartial
	}

	if !slices.Contains(out.LimitReasons, reason) {
		out.LimitReasons = append(out.LimitReasons, reason)
	}
}
