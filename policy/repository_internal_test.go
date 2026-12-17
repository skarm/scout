package policy

import (
	"slices"
	"testing"

	"github.com/skarm/scout/report"
)

func repositoryDecision(g *Gate, r *report.Repository, plan report.RepositoryPlan, comparison *report.UpdateDelta, now int64) report.Evaluation {
	run := report.Run{State: report.RunComplete, Comparison: comparison, Targets: []report.TargetResult{{Analysis: report.Analysis{Repository: r}}}}
	run.Plan.Repository = &plan
	result := gateEvaluation{evaluation: report.Evaluation{Decision: report.Allow}, reasons: map[string]struct{}{}}
	g.repository(run, &result, now)
	return result.evaluation
}

func TestRepositoryApprovalIsScopedToOneEvaluation(t *testing.T) {
	g, err := New(Options{FailAt: report.High})
	if err != nil {
		t.Fatal(err)
	}
	approved := g.WithRepositoryApproval("trusted")
	if g.Digest() != approved.Digest() {
		t.Fatal("approval changed policy identity")
	}
	r := &report.Repository{Previous: "trusted", Changes: &report.RepositoryDelta{}}
	changed := &report.RepositoryDelta{Files: []string{"AGENTS.md"}}
	for _, tc := range []struct {
		gate       *Gate
		repo       *report.Repository
		comparison *report.UpdateDelta
		reason     string
	}{
		{approved, r, nil, ""},
		{g, r, nil, "repository_approval_mismatch"},
		{g, nil, nil, "repository_unavailable"},
		{g, &report.Repository{Entries: []report.RepositoryEntry{{Review: true}}}, nil, "repository_first_review"},
		{approved, &report.Repository{Previous: "trusted", Changes: changed}, nil, "repository_changes_require_review"},
		{g, r, &report.UpdateDelta{}, "repository_changes_require_review"},
		{g, r, &report.UpdateDelta{Repository: &report.RepositoryDelta{}}, ""},
	} {
		got := repositoryDecision(tc.gate, tc.repo, report.RepositoryPlan{}, tc.comparison, 0)
		if tc.reason == "" {
			if got.Decision != report.Allow || len(got.Reasons) != 0 {
				t.Errorf("unexpected review: %+v", got)
			}
		} else if got.Decision != report.Review || !slices.Equal(got.Reasons, []string{tc.reason}) {
			t.Errorf("want %s, got %+v", tc.reason, got)
		}
	}
}

func TestRepositoryExceptionAndPackageExpireIndependently(t *testing.T) {
	r := &report.Repository{Matches: []report.RepositoryMatch{{ExceptionID: "test", ExceptionUntil: 100}}}
	g := &Gate{options: Options{RepositoryPack: "pinned", BlockRepositoryMatches: true}}
	for _, tc := range []struct {
		now, expiry int64
		want        report.Decision
		reasons     []string
	}{
		{99, 101, report.Allow, []string{"repository_indicator_exception"}},
		{100, 101, report.Block, []string{"repository_indicator_match"}},
		{99, 99, report.Block, []string{"repository_pack_untrusted_or_expired", "repository_indicator_match"}},
	} {
		got := repositoryDecision(g, r, report.RepositoryPlan{Pack: "pinned", PackExpires: tc.expiry}, nil, tc.now)
		if got.Decision != tc.want || !slices.Equal(got.Reasons, tc.reasons) {
			t.Errorf("now=%d expiry=%d: %+v", tc.now, tc.expiry, got)
		}
	}
}
