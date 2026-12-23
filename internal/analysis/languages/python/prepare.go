package python

import (
	"context"
	"slices"

	"github.com/skarm/scout/internal/analysis/analysisbudget"
	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/parse"
)

func Prepare(ctx context.Context, docs []document.File, ids []string, candidates int, operations uint64) Facts {
	if operations > 0 {
		ctx = analysisbudget.WithLimit(ctx, operations)
	}

	facts := make(Facts, len(docs))

	remaining := make(map[string]int, len(ids))
	for _, id := range ids {
		remaining[id] = max(0, candidates)
	}

	var empty *pythonFacts

	for _, doc := range docs {
		path := doc.Artifact().Metadata().Path
		units := doc.Units()

		if !slices.ContainsFunc(units, hasPythonTree) && ctx.Err() == nil {
			// A finished stream with no matches is independent of the remaining
			// candidate quota and can be shared across unparsed files in this run.
			if empty == nil {
				empty = newPythonFactsWithin(remaining)
				empty.finish(nil, false)
			}

			facts[path] = empty

			continue
		}

		collected := newPythonFactsWithin(remaining)
		collectPythonInto(ctx, units, collected)

		for id, rule := range collected.outputs {
			remaining[id] -= rule.MatchCount()
		}

		facts[path] = collected
	}

	return facts
}

func collectPython(ctx context.Context, doc document.File, ids []string, candidates int) *pythonFacts {
	facts := newPythonFacts(ids, candidates)
	collectPythonInto(ctx, doc.Units(), facts)

	return facts
}

func hasPythonTree(unit document.Unit) bool {
	tree, ok := unit.Tree.(parse.PythonTree)

	return ok && tree.Root != nil
}

func collectPythonInto(ctx context.Context, units []document.Unit, facts *pythonFacts) {
	limited := false

	for _, unit := range units {
		tree, ok := unit.Tree.(parse.PythonTree)
		if !ok || tree.Root == nil {
			continue
		}

		facts.beginUnit()
		walker := pyWalker{metered: analysisbudget.HasLimit(ctx), ctx: ctx, unit: unit, facts: facts}
		walker.block(tree.Root.List(frontend.Body), newPyState(), 0)

		for name, width := range walker.projections {
			if walker.returnWidths[name] != width {
				walker.limited = true
			}
		}

		limited = limited || walker.limited
		if walker.err != nil || walker.truncated {
			if walker.truncated && walker.err == nil {
				walker.err = check.ErrOperationLimit
			}

			facts.finish(walker.err, false)

			return
		}

		if facts.exhausted() {
			return
		}
	}

	for _, rule := range facts.outputs {
		rule.FinishFlow(ctx.Err(), limited)
	}
}
