package signatures

import (
	"context"
	"errors"
	"reflect"
	"slices"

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

		rules := map[string]bool{}
		for _, m := range c.Expected {
			if m.Rule == "" || rules[m.Rule] || len(m.Spans) > maxSignatureMatchSpans {
				return nil, errors.New("invalid expected signature")
			}

			rules[m.Rule] = true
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
func Evaluate(ctx context.Context, o Options, cases []Case) (Quality, error) {
	var q Quality
	if ctx == nil || !o.Enabled {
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

	source := selectedRules(o)

	engine, err := compileInventory(ctx, source, &q.Inventory)
	if err != nil {
		return q, err
	}
	defer engine.close()

	q.Engine = Backend()
	q.SHA256 = hash([]byte(source))
	q.Pack = cloneRulepack(o.Rulepack)

	q.Passed = true
	if cases == nil {
		return q, ctx.Err()
	}

	result, err := check(ctx, inputs, o, engine, false, q.SHA256)
	if err != nil {
		return q, err
	}

	q.Scores = &Metrics{}
	for i, out := range result.Outcomes {
		q.record(cases[i], out)
	}

	q.Scores.finish()

	return q, ctx.Err()
}

func (q *Quality) record(c Case, out Outcome) {
	r := CaseResult{ID: c.ID, Status: out.Status, Actual: out.Matches, Truncated: out.Truncated, LimitReasons: out.LimitReasons}
	if out.Truncated || out.Status != report.OutcomeCompleted {
		q.Incomplete++
		q.Passed = false
		q.Cases = append(q.Cases, r)

		return
	}

	seen := map[string]bool{}
	for _, m := range out.Matches {
		if seen[m.Rule] {
			q.Duplicates++
			q.Passed = false

			continue
		}

		seen[m.Rule] = true

		i := slices.IndexFunc(c.Expected, func(e Match) bool { return e.Rule == m.Rule })
		if i < 0 {
			q.Scores.FP++

			r.Unexpected = append(r.Unexpected, m.Rule)

			continue
		}

		q.Scores.TP++

		e := c.Expected[i]
		if e.Category != "" && e.Category != m.Category || e.Severity != "" && e.Severity != m.Severity || e.Spans != nil && !slices.EqualFunc(e.Spans, m.Spans, func(want, got Span) bool {
			return want.Start == got.Start && want.End == got.End && (want.Role == "" || want.Role == got.Role)
		}) {
			r.Mismatch = append(r.Mismatch, m.Rule)
		}
	}

	for _, e := range c.Expected {
		if !seen[e.Rule] {
			r.Missing = append(r.Missing, e.Rule)
			q.Scores.FN++
		}
	}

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
