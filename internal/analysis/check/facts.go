package check

import "slices"

// Facts is a bounded, append-only observation stream. One preparation owner
// writes it; after Finish, concurrent consumers replay independent result copies.
type Facts struct {
	matches     []Match
	err         error
	limit       int
	limited     bool
	flowLimited bool
	done        bool
}

// NewFacts creates an observation stream with a nonnegative match ceiling. A
// negative limit becomes zero.
func NewFacts(limit int) *Facts { return &Facts{limit: max(0, limit)} }

// Admit checks the collection budget before a caller maps or validates a new
// candidate. An earlier cap cannot be replaced by a later preparation failure.
func (f *Facts) Admit() bool {
	if f == nil || f.done {
		return false
	}

	if len(f.matches) >= f.limit {
		f.Finish(nil, true)
		return false
	}

	return true
}

// Add appends a match only while collection is admitted and the stream remains
// open.
func (f *Facts) Add(match Match) {
	if f.Admit() {
		f.matches = append(f.matches, match)
	}
}

// Finish preserves the first terminal observation. A simultaneous error is
// stronger than a semantic limitation, but never replaces an earlier cap.
func (f *Facts) Finish(err error, limited bool) {
	if f == nil || f.done {
		return
	}

	f.err, f.limited, f.done = err, limited, true
}

// FinishFlow records unresolved data flow without claiming matches were
// dropped. An earlier retention stop or a walker error takes precedence.
func (f *Facts) FinishFlow(err error, limited bool) {
	if f.Done() {
		return
	}

	f.flowLimited = err == nil && limited
	f.Finish(err, limited)
}

// Done reports whether collection has reached a terminal observation. A nil
// stream is done.
func (f *Facts) Done() bool { return f == nil || f.done }

// MatchCount returns the number of admitted matches, or zero for a nil stream.
func (f *Facts) MatchCount() int {
	if f == nil {
		return 0
	}

	return len(f.matches)
}

// Result checks completion before the consumer budget, so an exact complete
// prefix remains complete. Budget exhaustion precedes later limitations/errors.
func (f *Facts) Result(limit int) (Result, error) {
	var out Result
	if f == nil {
		return out, nil
	}

	n := min(len(f.matches), max(0, limit))
	if n != 0 {
		out.Matches = make([]Match, n)
		for i, match := range f.matches[:n] {
			match.Trace = slices.Clone(match.Trace)
			match.Related = slices.Clone(match.Related)
			match.ContextSignals = slices.Clone(match.ContextSignals)
			out.Matches[i] = match
		}
	}

	switch {
	case n < len(f.matches):
		out.Truncated = true
	case f.err != nil && n < limit:
		return out, f.err
	case f.err != nil || f.limited:
		out.Truncated = true
		out.FlowLimited = f.flowLimited
	}

	return out, nil
}
