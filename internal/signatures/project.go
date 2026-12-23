package signatures

import (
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

		orig := Span{Start: loc.Start, End: loc.End}
		if !slices.Contains(mapped, orig) {
			mapped = append(mapped, orig)
		}
	}

	return mapped, len(mapped) > 0
}

func retainMapped(dst *Outcome, m Match) {
	for i, raw := range dst.Matches {
		if raw.Rule == m.Rule {
			if m.Severity.Rank() > raw.Severity.Rank() {
				dst.Matches[i] = m
			}

			return
		}
	}

	if len(dst.Matches) < maxSignatureMatches {
		dst.Matches = append(dst.Matches, m)
		return
	}

	dst.Truncated = true
	MarkIncomplete(dst, "yara_rule_limit")

	weakest := slices.MinFunc(dst.Matches, func(a, b Match) int { return a.Severity.Rank() - b.Severity.Rank() })
	if m.Severity.Rank() > weakest.Severity.Rank() {
		i := slices.IndexFunc(dst.Matches, func(a Match) bool { return a.Rule == weakest.Rule })
		dst.Matches[i] = m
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
