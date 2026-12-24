package configuration

import (
	"hash/maphash"
	"slices"

	"github.com/skarm/scout/report"
)

const traceRefLimit = 128 * 25

// Routes in reports and suffixes in summaries borrow immutable, capacity-
// clipped slices. Hashes only select candidates, never establish equality.
type traceRoutes struct {
	seed  maphash.Seed
	paths map[uint64][][]report.SourceRef
	sites map[uint64][]int
	page  []report.SourceRef
}

func (r *traceRoutes) init() {
	if r.sites == nil {
		r.seed = maphash.MakeSeed()
		r.paths = make(map[uint64][][]report.SourceRef)
		r.sites = make(map[uint64][]int)
	}
}

func (r *traceRoutes) intern(via []report.SourceRef, remaining int) ([]report.SourceRef, int, bool) {
	r.init()

	if remaining < 0 {
		return nil, 0, false
	}

	if len(via) == 0 {
		return nil, 0, true
	}

	if len(via) > traceRefLimit {
		return nil, 0, false
	}

	var hash maphash.Hash
	hash.SetSeed(r.seed)

	shared, known := 0, 0

	for i, ref := range via {
		maphash.WriteComparable(&hash, ref)

		n := i + 1
		for _, path := range r.paths[hash.Sum64()] {
			if !slices.Equal(path, via[:n]) {
				continue
			}

			known = n
			if n == len(via) {
				return path, 0, true
			}

			if n <= len(r.page) && &path[0] == &r.page[len(r.page)-n] && len(via)-n <= cap(r.page)-len(r.page) {
				shared = n
			}
		}
	}

	cost := len(via) - shared
	if cost > remaining {
		return nil, 0, false
	}

	if cost > cap(r.page)-len(r.page) {
		r.page = make([]report.SourceRef, 0, max(32, cost))
	}

	start := len(r.page) - shared
	r.page = append(r.page, via[shared:]...)
	path := slices.Clip(r.page[start:])

	hash.Reset()

	for i, ref := range path {
		maphash.WriteComparable(&hash, ref)

		if i >= known {
			key := hash.Sum64()
			r.paths[key] = append(r.paths[key], path[:i+1:i+1])
		}
	}

	return path, cost, true
}

func (r *traceRoutes) lookup(causes []report.TraceCause, ref report.SourceRef, via []report.SourceRef, reason string) (uint64, bool) {
	r.init()

	var hash maphash.Hash
	hash.SetSeed(r.seed)
	maphash.WriteComparable(&hash, ref)
	maphash.WriteComparable(&hash, reason)

	for _, v := range via {
		maphash.WriteComparable(&hash, v)
	}

	key := hash.Sum64()
	for _, i := range r.sites[key] {
		c := causes[i]
		if c.Location == ref && c.Reason == reason && slices.Equal(c.Via, via) {
			return key, true
		}
	}

	return key, false
}
