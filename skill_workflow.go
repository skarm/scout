package scout

import (
	"context"
	"slices"
	"time"

	"github.com/skarm/scout/report"
)

const workflowTimeout = 25 * time.Millisecond

type withoutSkillWorkflowsKey struct{}

// WithoutSkillWorkflows omits advisory workflow observations from scans using
// this context. It is intended for composed operations and bounded transports.
func WithoutSkillWorkflows(ctx context.Context) context.Context {
	return context.WithValue(ctx, withoutSkillWorkflowsKey{}, true)
}

func addSkillWorkflows(ctx context.Context, baseline report.Run, outcomes []targetOutcome) report.Run {
	if baseline.Digest == "" || ctx.Err() != nil ||
		!slices.ContainsFunc(outcomes, func(result targetOutcome) bool { return result.workflows != nil }) {
		return baseline
	}

	ctx, cancel := context.WithTimeout(ctx, workflowTimeout)
	defer cancel()

	sections := make([]*report.SkillWorkflows, len(outcomes))
	remaining := report.MaxSkillWorkflowsPerRun

	for i, outcome := range outcomes {
		if outcome.workflows == nil {
			continue
		}

		section := outcome.workflows.Evaluate(ctx, baseline.Targets[i].Analysis.Artifact, remaining)
		remaining -= len(section.Examples)
		sections[i] = section
	}

	updated, err := baseline.WithSkillWorkflows(ctx, sections)
	if err != nil {
		return baseline
	}

	return updated
}
