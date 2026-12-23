package signatures

import (
	"context"
	"errors"
	"reflect"
	"slices"

	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

type Inventory struct {
	Rules        []string `json:"rules"`
	WarningCodes []string `json:"warning_codes,omitempty"`
}

type Case struct {
	ID       string  `json:"id"`
	Text     *string `json:"text"`
	Expected []Match `json:"expected"`
}

type Metrics struct {
	TP        int      `json:"true_positive"`
	FP        int      `json:"false_positive"`
	FN        int      `json:"false_negative"`
	Precision *float64 `json:"precision"`
	Recall    *float64 `json:"recall"`
	F1        *float64 `json:"f1"`
}

type Quality struct {
	Inventory
	Engine     Capability               `json:"engine"`
	SHA256     string                   `json:"rules_sha256"`
	Pack       *report.RulepackIdentity `json:"pack,omitempty"`
	Cases      []CaseResult             `json:"cases,omitempty"`
	Scores     *Metrics                 `json:"scores,omitempty"`
	Incomplete int                      `json:"incomplete"`
	Duplicates int                      `json:"duplicates"`
	Passed     bool                     `json:"passed"`
}

type CaseResult struct {
	ID           string   `json:"id"`
	LimitReasons []string `json:"limit_reasons,omitempty"`
	Truncated    bool     `json:"truncated"`
	Status       string   `json:"status"`
	Actual       []Match  `json:"actual"`
	Missing      []string `json:"missing,omitempty"`
	Unexpected   []string `json:"unexpected,omitempty"`
	Mismatch     []string `json:"mismatch,omitempty"`
}

func caseInputs(cases []Case, o Options) ([]Input, error) {
	if len(cases) == 0 || len(cases) > o.MaxFiles {
		return nil, errors.New("invalid YARA case count")
	}

	ids := map[string]bool{}

	inputs := make([]Input, len(cases))
	for i, c := range cases {
		if c.ID == "" || len(c.ID) > 128 || ids[c.ID] || c.Text == nil || c.Expected == nil || len(c.Expected) > maxSignatureMatches {
			return nil, errors.New("invalid or duplicate YARA case")
		}

		ids[c.ID] = true

		for j, m := range c.Expected {
			if m.Rule == "" || len(m.Spans) > maxSignatureMatchSpans || containsMatch(c.Expected[:j], m) {
				return nil, errors.New("invalid or duplicate expected signature")
			}

			for _, s := range m.Spans {
				if !validSignatureSpan(s, len(*c.Text)) {
					return nil, errors.New("invalid expected range")
				}
			}
		}

		inputs[i] = Input{Path: c.ID, Data: *c.Text, SHA256: hash([]byte(*c.Text))}
	}

	return inputs, nil
}

// Evaluate compiles exactly the selected production rules. A nil suite requests validation only.
func Evaluate(ctx context.Context, o Options, cases []Case, normalize func(context.Context, string) ([]source.View, bool)) (Quality, error) {
	var q Quality
	if ctx == nil || !o.Enabled || normalize == nil {
		return q, errors.New("invalid YARA evaluation")
	}

	if err := o.Validate(); err != nil {
		return q, err
	}

	var inputs []Input

	if cases != nil {
		var err error

		inputs, err = caseInputs(cases, o)
		if err != nil {
			return q, err
		}
	}

	rules := selectedRules(o)

	engine, err := compileInventory(ctx, rules, &q.Inventory)
	if err != nil {
		return q, err
	}
	defer engine.close()

	q.Engine = Backend()
	q.SHA256 = hash([]byte(rules))
	q.Pack = cloneRulepack(o.Rulepack)

	q.Passed = true
	if cases == nil {
		return q, ctx.Err()
	}

	result, err := check(ctx, inputs, o, engine, false, q.SHA256)
	if err != nil {
		return q, err
	}

	InspectViews(ctx, &result, inputs, o, nil, func(i int) ([]source.View, bool) { return normalize(ctx, inputs[i].Data) })

	q.Scores = &Metrics{}
	for i, out := range result.Outcomes {
		q.record(cases[i], out)
	}

	q.Scores.finish()

	return q, ctx.Err()
}

func (q *Quality) record(c Case, out Outcome) {
	r := CaseResult{ID: c.ID, Status: out.Status, Actual: out.Matches, Truncated: out.Truncated, LimitReasons: out.LimitReasons}
	for i, m := range r.Actual {
		r.Actual[i].Severity = EffectiveSeverity(m)
	}

	if out.Truncated || out.Status != report.OutcomeCompleted {
		q.Incomplete++
		q.Passed = false
		q.Cases = append(q.Cases, r)

		return
	}

	want := groupMatches(c.Expected)

	got := groupMatches(r.Actual)
	for i, m := range r.Actual {
		if containsMatch(r.Actual[:i], m) {
			q.Duplicates++
			q.Passed = false
		}
	}
	// Scores count case/rule pairs. The evidence contract additionally
	// requires a distinct actual observation for every expected occurrence.
	for rule, expected := range want {
		actual := got[rule]
		if len(actual) == 0 {
			r.Missing = append(r.Missing, rule)
			q.Scores.FN++

			continue
		}

		q.Scores.TP++

		if !sameEvidence(expected, actual) {
			r.Mismatch = append(r.Mismatch, rule)
		}
	}

	for rule := range got {
		if len(want[rule]) == 0 {
			r.Unexpected = append(r.Unexpected, rule)
			q.Scores.FP++
		}
	}

	slices.Sort(r.Missing)
	slices.Sort(r.Unexpected)
	slices.Sort(r.Mismatch)

	if len(r.Missing)+len(r.Unexpected)+len(r.Mismatch) > 0 {
		q.Passed = false
	}

	q.Cases = append(q.Cases, r)
}

func (m *Metrics) finish() {
	ratio := func(a, b int) *float64 {
		if b == 0 {
			return nil
		}

		v := float64(a) / float64(b)

		return &v
	}
	m.Precision = ratio(m.TP, m.TP+m.FP)
	m.Recall = ratio(m.TP, m.TP+m.FN)
	m.F1 = ratio(2*m.TP, 2*m.TP+m.FP+m.FN)
}

type Comparison struct {
	Before  Quality  `json:"before"`
	After   Quality  `json:"after"`
	Added   []string `json:"added_rules"`
	Removed []string `json:"removed_rules"`
	Changed []string `json:"changed_cases"`
}

// CompareQuality compares results from the same ordered suite.
func CompareQuality(a, b Quality) Comparison {
	diff := Comparison{Before: a, After: b, Added: []string{}, Removed: []string{}, Changed: []string{}}
	for _, name := range a.Rules {
		if _, ok := slices.BinarySearch(b.Rules, name); !ok {
			diff.Removed = append(diff.Removed, name)
		}
	}

	for _, name := range b.Rules {
		if _, ok := slices.BinarySearch(a.Rules, name); !ok {
			diff.Added = append(diff.Added, name)
		}
	}

	for i, c := range b.Cases {
		if i >= len(a.Cases) || !reflect.DeepEqual(a.Cases[i], c) {
			diff.Changed = append(diff.Changed, c.ID)
		}
	}

	return diff
}

func expectedMatch(e, m Match) bool {
	if e.Rule != m.Rule || e.View != "" && e.View != m.View || e.Category != "" && e.Category != m.Category || e.Severity != "" && e.Severity != m.Severity || e.ConditionOnly && !m.ConditionOnly {
		return false
	}

	return e.Spans == nil || slices.EqualFunc(e.Spans, m.Spans, func(want, got Span) bool {
		return want.Start == got.Start && want.End == got.End && (want.Role == "" || want.Role == got.Role)
	})
}

func containsMatch(matches []Match, m Match) bool {
	return slices.ContainsFunc(matches, func(other Match) bool { return reflect.DeepEqual(other, m) })
}

func groupMatches(matches []Match) map[string][]Match {
	groups := make(map[string][]Match)
	for _, m := range matches {
		groups[m.Rule] = append(groups[m.Rule], m)
	}

	return groups
}

// Augmenting paths let specific and wildcard expectations coexist without
// depending on order. Both sides are bounded by maxSignatureMatches.
func sameEvidence(want, got []Match) bool {
	if len(want) != len(got) {
		return false
	}

	owner := make([]int, len(got))

	var assign func(int, []bool) bool

	assign = func(i int, seen []bool) bool {
		for j, m := range got {
			if seen[j] || !expectedMatch(want[i], m) {
				continue
			}

			seen[j] = true
			if owner[j] == 0 || assign(owner[j]-1, seen) {
				owner[j] = i + 1
				return true
			}
		}

		return false
	}
	for i := range want {
		if !assign(i, make([]bool, len(got))) {
			return false
		}
	}

	return true
}
