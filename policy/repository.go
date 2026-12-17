package policy

import "github.com/skarm/scout/report"

// Digest is the identity of the policy, independent of any repository approval.
func (g *Gate) Digest() string { return g.digest }

// WithRepositoryApproval binds this evaluation to a trusted local state record.
func (g *Gate) WithRepositoryApproval(digest string) *Gate {
	copyGate := *g
	copyGate.repositoryDigest = digest

	return &copyGate
}

func (g *Gate) repository(run report.Run, result *gateEvaluation, now int64) {
	if g.options.Approvals != nil || g.options.ApprovedSnapshotSHA256 != "" {
		result.review("incompatible_package_approval")
	}

	if len(run.Targets) == 0 {
		return
	}

	r := run.Targets[len(run.Targets)-1].Analysis.Repository
	if r == nil {
		result.review("repository_unavailable")
		return
	}

	plan := run.Plan.Repository
	if plan.Pack != g.options.RepositoryPack || plan.Pack != "" && now >= plan.PackExpires {
		result.review("repository_pack_untrusted_or_expired")
	}

	for _, match := range r.Matches {
		if plan.Pack != "" && plan.Pack == g.options.RepositoryPack && match.ExceptionID != "" && match.ExceptionUntil > now && plan.PackExpires > now && run.State == report.RunComplete {
			result.add("repository_indicator_exception")
			continue
		}

		if g.options.BlockRepositoryMatches {
			result.evaluation.Decision = report.Block
		}

		result.review("repository_indicator_match")
	}

	if run.Comparison != nil {
		if run.Comparison.Repository == nil || len(run.Comparison.Repository.Changes) > 0 {
			result.review("repository_changes_require_review")
		}

		return
	}

	if r.Previous != g.repositoryDigest {
		result.review("repository_approval_mismatch")
		return
	}

	if r.Previous != "" {
		if r.Changes == nil || len(r.Changes.Files) > 0 || len(r.Changes.Changes) > 0 {
			result.review("repository_changes_require_review")
		}

		return
	}

	for _, e := range r.Entries {
		if e.Review {
			result.review("repository_first_review")
			return
		}
	}
}
