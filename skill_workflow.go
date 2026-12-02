package scout

import (
	"context"
	"reflect"
	"slices"
	"time"

	"github.com/skarm/scout/report"
)

const (
	workflowTimeout         = 25 * time.Millisecond
	workflowSealNodes       = 65536
	workflowSealStringBytes = 2 << 20
)

func addSkillWorkflows(ctx context.Context, baseline report.Run, outcomes []targetOutcome, seal func(report.Run) (report.Run, error)) report.Run {
	if baseline.Digest == "" || ctx.Err() != nil ||
		!slices.ContainsFunc(outcomes, func(result targetOutcome) bool { return result.workflows != nil }) {
		return baseline
	}

	ctx, cancel := context.WithTimeout(ctx, workflowTimeout)
	defer cancel()

	extra := baseline
	extra.Targets = slices.Clone(baseline.Targets)
	remaining := report.MaxSkillWorkflowsPerRun

	for i, outcome := range outcomes {
		if outcome.workflows == nil {
			continue
		}

		analysis := &extra.Targets[i].Analysis
		section := outcome.workflows.Evaluate(ctx, analysis.Artifact, remaining)
		remaining -= len(section.Examples)
		analysis.SkillWorkflows = section
	}

	if ctx.Err() != nil || !admitWorkflowSeal(ctx, extra) {
		return baseline
	}

	updated, err := seal(extra)
	if err != nil || ctx.Err() != nil {
		return baseline
	}

	return updated
}

type workflowSealBudget struct {
	ctx          context.Context
	nodes, bytes int
}

func admitWorkflowSeal(ctx context.Context, run report.Run) bool {
	budget := workflowSealBudget{ctx: ctx, nodes: workflowSealNodes, bytes: workflowSealStringBytes}

	return ctx.Err() == nil && budget.visit(reflect.ValueOf(run)) && ctx.Err() == nil
}

// visit preflights all data copied by SealRun, including fields omitted from
// the canonical digest. It does not serialize or traverse the bytes of strings.
func (b *workflowSealBudget) visit(v reflect.Value) bool {
	b.nodes--
	if b.nodes < 0 || b.nodes%64 == 0 && b.ctx.Err() != nil {
		return false
	}

	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		return v.IsNil() || b.visit(v.Elem())
	case reflect.String:
		b.bytes -= v.Len()
		return b.bytes >= 0
	case reflect.Struct:
		if v.NumField() > b.nodes {
			return false
		}

		for i := range v.NumField() {
			if !b.visit(v.Field(i)) {
				return false
			}
		}
	case reflect.Array, reflect.Slice:
		if v.Len() > b.nodes {
			return false
		}

		for i := range v.Len() {
			if !b.visit(v.Index(i)) {
				return false
			}
		}
	case reflect.Map:
		if v.Len() > b.nodes/2 {
			return false
		}

		entries := v.MapRange()
		for entries.Next() {
			if !b.visit(entries.Key()) || !b.visit(entries.Value()) {
				return false
			}
		}
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
	default:
		return false
	}

	return true
}
