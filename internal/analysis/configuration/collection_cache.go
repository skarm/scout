package configuration

import (
	"slices"

	"github.com/skarm/scout/report"
)

type collectionOccurrence struct {
	call report.CollectionCall
	last int
}

func (x *fsTrace) collection(c report.CollectionCall) {
	x.collectionSeq++
	for i, entry := range x.collectionHistory {
		v := entry.call
		if v.Location == c.Location && v.WholeInput == c.WholeInput && slices.Equal(v.Parameters, c.Parameters) && slices.Equal(v.Conditions, c.Conditions) && slices.Equal(v.Negated, c.Negated) {
			x.collectionHistory[i].last = x.collectionSeq
			return
		}
	}

	sites := x.tool.CollectionCalls
	index := slices.IndexFunc(sites, func(v report.CollectionCall) bool {
		return v.Location == c.Location && v.WholeInput == c.WholeInput && slices.Equal(v.Parameters, c.Parameters)
	})

	cost := len(c.Conditions) + 1
	if index < 0 {
		cost += 2
	}

	if x.collectionCost+cost > traceRefLimit || index < 0 && len(sites) >= 128 {
		x.limited = true
		x.activity++

		return
	}

	x.collectionCost += cost

	x.collectionHistory = append(x.collectionHistory, collectionOccurrence{c, x.collectionSeq})
	if index < 0 {
		x.tool.CollectionCalls = append(x.tool.CollectionCalls, c)
		return
	}

	sites[index].OtherContexts = append(sites[index].OtherContexts, report.BranchContext{Conditions: c.Conditions, Negated: c.Negated})
}

func (x *fsTrace) cacheCollections(key visit, caller *frame, start int) {
	summary, ok := x.memo[key]
	if !ok || start == x.collectionSeq {
		return
	}

	depth := 0
	if caller != nil {
		depth = len(caller.conditions)
	}

	for _, entry := range x.collectionHistory {
		if entry.last <= start {
			continue
		}

		c := entry.call
		if len(c.Conditions) < depth || len(c.Conditions) >= 12 {
			delete(x.memo, key)
			return
		}

		c.Conditions = c.Conditions[depth:]
		c.Negated = c.Negated[depth:]
		summary.collections = append(summary.collections, c)
	}

	x.memo[key] = summary
}

func (x *fsTrace) replayCollections(caller *frame, calls []report.CollectionCall) {
	for _, c := range calls {
		if caller != nil {
			c.Conditions = slices.Concat(caller.conditions, c.Conditions)

			c.Negated = slices.Concat(caller.negated, c.Negated)
			if len(c.Conditions) > 12 {
				c.Conditions = c.Conditions[:12]
				c.Negated = c.Negated[:12]
			}
		}

		x.collection(c)
	}
}
