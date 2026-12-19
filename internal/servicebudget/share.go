// Package servicebudget partitions service requests across a multi-run command.
package servicebudget

import "context"

type (
	shareKey struct{}
	share    struct{ index, count int }
)

// WithShare assigns a run its deterministic share before targets are scheduled.
func WithShare(ctx context.Context, index, count int) context.Context {
	return context.WithValue(ctx, shareKey{}, share{index, count})
}

// Requests returns the whole budget for a standalone run.
func Requests(ctx context.Context, total int) int {
	s, ok := ctx.Value(shareKey{}).(share)
	if !ok {
		return total
	}

	n := total / s.count
	if s.index < total%s.count {
		n++
	}

	return n
}
