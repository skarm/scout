// Package evaluation measures labelled, read-only scan corpora. It never
// executes cases or treats known static blind spots as successful negatives.
package evaluation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sort"
	"time"

	"github.com/skarm/scout"
	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/languages/javascript"
	"github.com/skarm/scout/internal/analysis/languages/python"
	"github.com/skarm/scout/internal/analysis/languages/shell"
	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"
)

const (
	upperLatencyPercentile = 95
	percentileScale        = 100
	MaxCorpusBytes         = 8 << 20
)

type Case struct {
	ID            string   `json:"id"`
	Category      string   `json:"category"`
	Label         string   `json:"label"`
	Path          string   `json:"path,omitempty"`
	Content       string   `json:"content,omitempty"`
	ExpectedRules []string `json:"expected_rules"`
	SourceID      string   `json:"source_id,omitempty"`
	Split         string   `json:"split,omitempty"`
	Files         []File   `json:"files,omitempty"`
}
type File struct {
	Path       string `json:"path"`
	Content    string `json:"content"`
	Executable bool   `json:"executable,omitempty"`
}
type Source struct {
	ID          string `json:"id"`
	Origin      string `json:"origin"`
	Revision    string `json:"revision"`
	License     string `json:"license"`
	LabelReview string `json:"label_review"`
}
type Corpus struct {
	SchemaVersion int      `json:"schema_version"`
	Kind          string   `json:"kind"`
	Cases         []Case   `json:"cases"`
	Sources       []Source `json:"sources,omitempty"`
}
type counts struct {
	DetectedPositive         int `json:"detected_positive"`
	MissedPositive           int `json:"missed_positive"`
	IncompleteMissedPositive int `json:"incomplete_missed_positive"`
	FalsePositiveBenign      int `json:"false_positive_benign"`
	CompleteNegativeBenign   int `json:"complete_negative_benign"`
	UnresolvedBenign         int `json:"unresolved_benign"`
	Ambiguous                int `json:"ambiguous_excluded"`
	Incomplete               int `json:"incomplete"`
}
type Metrics struct {
	Observations      int      `json:"observations"`
	DuplicateFindings int      `json:"duplicate_findings"`
	IncompleteRate    *float64 `json:"incomplete_rate"`
	counts
	SignalPrecision   *float64             `json:"signal_precision"`
	SignalRecall      *float64             `json:"signal_recall"`
	SignalF1          *float64             `json:"signal_f1"`
	FalsePositiveRate *float64             `json:"false_positive_rate"`
	ExpectedRules     *ExpectedRuleMetrics `json:"expected_rules,omitempty"`
}
type ExpectedRuleMetrics struct {
	CasesMatched int     `json:"cases_matched"`
	CasesMissed  int     `json:"cases_missed"`
	MatchRate    float64 `json:"case_match_rate"`
}

// Execution keeps the scanner state and projected admission separate from
// detection metrics and the exit code of the evaluation command.
type Execution struct {
	State             report.State `json:"run_state"`
	UnsupportedTasks  int          `json:"unsupported_validation_tasks"`
	PolicyDigest      string       `json:"policy_digest"`
	PolicyReasons     []string     `json:"policy_reasons"`
	AdmissionExitCode int          `json:"admission_exit_code"`
}

type Result struct {
	ScopeDiagnostics     []string              `json:"scope_diagnostics,omitempty"`
	DuplicateFindings    int                   `json:"duplicate_findings"`
	ID                   string                `json:"id"`
	Category             string                `json:"category"`
	Label                string                `json:"label"`
	Rules                []string              `json:"rules"`
	ExpectedRulesMatched *bool                 `json:"expected_rules_matched,omitempty"`
	Decision             string                `json:"decision"`
	Execution            Execution             `json:"execution"`
	Completeness         string                `json:"completeness"`
	ScanFailed           bool                  `json:"scan_failed"`
	DurationNS           int64                 `json:"duration_ns"`
	SourceID             string                `json:"source_id,omitempty"`
	Split                string                `json:"split,omitempty"`
	Review               *ReviewResult         `json:"review,omitempty"`
	Engine               report.EngineIdentity `json:"engine"`
	shellHookCase        ShellHookCase
}
type Report struct {
	SchemaVersion int                   `json:"schema_version"`
	EngineVersion string                `json:"engine_version"`
	CorpusKind    string                `json:"corpus_kind"`
	CorpusSHA256  string                `json:"corpus_sha256"`
	Inspection    report.InspectionPlan `json:"inspection"`
	Overall       Metrics               `json:"overall"`
	Categories    map[string]Metrics    `json:"categories"`
	Splits        map[string]Metrics    `json:"splits"`
	SelectedSplit string                `json:"selected_split"`
	SelectedCases int                   `json:"selected_cases"`
	Completed     bool                  `json:"completed"`
	LLM           *LLMReport            `json:"llm,omitempty"`
	P50NS         int64                 `json:"p50_scan_ns"`
	P95NS         int64                 `json:"p95_scan_ns"`
	Results       []Result              `json:"results"`
	Limitations   []string              `json:"limitations"`
	Gate          *GateResult           `json:"gate,omitempty"`
	LabelReview   *LabelReviewSummary   `json:"label_review,omitempty"`
	ShellHooks    *ShellHookReport      `json:"shell_hooks,omitempty"`
}

type ShellHookGap struct {
	Cases            int `json:"cases"`
	SoleGap          int `json:"sole_gap"`
	MissedPositive   int `json:"missed_positive"`
	UnresolvedBenign int `json:"unresolved_benign"`
}

type ShellHookReport struct {
	ByGap   map[string]ShellHookGap `json:"by_gap,omitempty"`
	Metrics Metrics                 `json:"metrics"`
	Cases   []ShellHookCase         `json:"cases"`
	Root    *ShellHookRoots         `json:"root_assumption,omitempty"`
}

type ShellHookCase struct {
	ID           string              `json:"id"`
	Signals      []string            `json:"observed_signals"`
	Completeness report.Completeness `json:"completeness"`
	Gaps         []string            `json:"gaps,omitempty"`
}

func Parse(data []byte) (Corpus, error) {
	if len(data) > MaxCorpusBytes {
		return Corpus{}, errors.New("corpus exceeds byte budget")
	}

	if err := validateJSON(data); err != nil {
		return Corpus{}, err
	}

	var c Corpus

	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()

	if err := d.Decode(&c); err != nil {
		return c, err
	}

	if d.Decode(new(any)) != io.EOF {
		return c, errors.New("trailing corpus data")
	}

	return c, c.validate()
}

// Measure requires a caller-selected offline scanner and an independent
// high-severity policy. Source content is never reported.
func Measure(ctx context.Context, scanner *scout.Scanner, data []byte) (Report, error) {
	return MeasureWithOptions(ctx, scanner, data, Options{})
}

// MeasureWithOptions keeps the offline baseline separate from an optional,
// explicitly configured reviewer. Split validation always covers the full corpus.
func MeasureWithOptions(ctx context.Context, scanner *scout.Scanner, data []byte, options Options) (r Report, err error) {
	if ctx == nil || scanner == nil {
		return Report{}, errors.New("context and scanner required")
	}

	if err := ctx.Err(); err != nil {
		return Report{}, err
	}

	c, err := Parse(data)
	if err != nil {
		return Report{}, err
	}

	c, labelReview, err := options.LabelReview.apply(c, data)
	if err != nil {
		return Report{}, err
	}

	if err := ctx.Err(); err != nil {
		return Report{}, err
	}

	plan := scanner.InspectionPlan()
	if err := validateOfflinePlan(plan); err != nil {
		return Report{}, err
	}

	if plan.ShellHookRoot != (report.ShellHookRoot{}) {
		return Report{}, errors.New("the default evaluation scanner cannot assume a shell hook root")
	}

	if err := options.validate(c); err != nil {
		return Report{}, err
	}

	rootCases, err := options.shellHookRootCases(c, plan)
	if err != nil {
		return Report{}, err
	}

	gate, err := policy.New(policy.Options{FailAt: report.High})
	if err != nil {
		return Report{}, err
	}

	h := sha256.Sum256(data)

	r = Report{
		SchemaVersion: 2,
		EngineVersion: scout.Version(),
		CorpusKind:    c.Kind,
		LabelReview:   labelReview,
		CorpusSHA256:  hex.EncodeToString(h[:]),
		Inspection:    plan,
		Categories:    map[string]Metrics{},
		Splits:        map[string]Metrics{},
		SelectedSplit: options.Split,
		Results:       []Result{},
		Limitations: []string{
			"Case-level signal detection against caller-supplied labels, not proof of safe execution or full malware precision/recall.",
			"Known static gaps count as missed positives when no finding is emitted; incomplete benign cases never count as true negatives. Ambiguous cases are excluded from precision/recall.",
			"An authored regression corpus is not an independent holdout. A declared independent corpus still requires external provenance and label review.",
			"Durations are local single-run wall times, not a controlled benchmark. No native memory or upstream differential evaluation is measured.",
			"Split isolation checks declared source groups and exact nonempty file bytes, not source authenticity, semantic duplicates, external training contamination or label quality.",
		},
	}
	if options.Reviewer != nil {
		r.LLM = newLLMReport(options)
		r.Limitations = append(r.Limitations, "LLM metrics count validated model proposals, not static findings or proof of malicious intent. Usage is provider-reported; cost uses operator-supplied rates and is not a billing record.")
	}

	if labelReview != nil {
		r.Limitations = append(r.Limitations, "Label review binds exact corpus bytes and explicit reviewer trust. Reviewer identity, independence and label correctness remain operator declarations, not authenticated facts.")
	}

	r.configureShellHookReport(options)

	durations := make([]int64, 0)
	defer func() { r.finish(durations) }()

	for _, tc := range c.Cases {
		if options.Split == "" || tc.Split == options.Split {
			r.SelectedCases++
		}
	}

	for _, tc := range c.Cases {
		if options.Split != "" && tc.Split != options.Split {
			continue
		}

		if err := ctx.Err(); err != nil {
			return r, err
		}

		caseScanner := scanner
		if rootCases[tc.ID] {
			caseScanner = options.ShellHookRootScanner
		}

		result, err := measureCase(ctx, caseScanner, gate, tc, options.Reviewer)
		if err != nil {
			return r, err
		}

		r.addCase(tc, result)
		durations = append(durations, result.DurationNS)
	}

	err = ctx.Err()
	r.Completed = err == nil

	return r, err
}

func (r *Report) configureShellHookReport(o Options) {
	if !o.ShellHooks {
		return
	}

	r.ShellHooks = &ShellHookReport{Cases: []ShellHookCase{}}
	r.Limitations = append(r.Limitations, "Shell hook metrics count observed eval, shell command text and generated script execution linked to captured hooks. A host environment write alone is not script execution by the hook. Coverage is scoped to those hooks and checks. A benign case without a signal stays unresolved if this scope is incomplete.")

	if o.ShellHookRoots != nil {
		root := *o.ShellHookRoots
		root.Cases = slices.Clone(root.Cases)
		r.ShellHooks.Root = &root
		r.Limitations = append(r.Limitations, "Selected simple hook commands assume the stated plugin host and shell-safe plugin root. Their coverage does not generalize to other launch environments.")

		if root.LCAll != "" {
			r.Limitations = append(r.Limitations, "The stated LC_ALL is an additional assumption at entry to the first captured hook script.")
		}
	}
}

func (r *Report) addCase(tc Case, result Result) {
	r.Results = append(r.Results, result)

	add(&r.Overall, result)
	m := r.Categories[tc.Category]
	add(&m, result)
	r.Categories[tc.Category] = m
	m = r.Splits[tc.Split]
	add(&m, result)

	r.Splits[tc.Split] = m
	if r.ShellHooks != nil && tc.Category == "shell_hooks" {
		r.ShellHooks.addCase(result.Label, result.shellHookCase)
	}

	if r.LLM != nil {
		r.LLM.add(result)
	}
}

func (h *ShellHookReport) addCase(label string, row ShellHookCase) {
	h.Cases = append(h.Cases, row)
	before := h.Metrics.counts
	add(&h.Metrics, Result{Label: label, Rules: row.Signals, Completeness: string(row.Completeness)})

	if row.Completeness == report.Complete || len(row.Gaps) == 0 {
		return
	}

	if h.ByGap == nil {
		h.ByGap = make(map[string]ShellHookGap)
	}

	// Count each reason once per case, even if several files share it.
	reasons := make(map[string]struct{}, len(row.Gaps))
	for _, code := range row.Gaps {
		reasons[code] = struct{}{}
	}

	for code := range reasons {
		g := h.ByGap[code]
		g.Cases++

		if len(reasons) == 1 {
			g.SoleGap++
		}

		g.MissedPositive += h.Metrics.MissedPositive - before.MissedPositive
		g.UnresolvedBenign += h.Metrics.UnresolvedBenign - before.UnresolvedBenign
		h.ByGap[code] = g
	}
}

func (r *Report) finish(durations []int64) {
	finish(&r.Overall)
	finishGroups(r.Categories)
	finishGroups(r.Splits)

	if r.ShellHooks != nil {
		finish(&r.ShellHooks.Metrics)
	}

	if r.LLM != nil {
		r.LLM.finish()
	}

	if len(durations) > 0 {
		slices.Sort(durations)
		r.P50NS = durations[(len(durations)-1)/2]
		r.P95NS = durations[(upperLatencyPercentile*len(durations)+percentileScale-1)/percentileScale-1]
	}
}

func add(m *Metrics, r Result) {
	m.Observations++

	m.DuplicateFindings += r.DuplicateFindings
	if r.ExpectedRulesMatched != nil {
		if m.ExpectedRules == nil {
			m.ExpectedRules = &ExpectedRuleMetrics{}
		}

		if *r.ExpectedRulesMatched {
			m.ExpectedRules.CasesMatched++
		} else {
			m.ExpectedRules.CasesMissed++
		}
	}

	incomplete := r.ScanFailed || r.Completeness != string(report.Complete)
	if incomplete {
		m.Incomplete++
	}

	signal := len(r.Rules) > 0
	switch r.Label {
	case labelSignal, labelKnownStaticGap:
		addPositive(m, signal, incomplete)
	case labelBenign:
		if signal {
			m.FalsePositiveBenign++
		} else if incomplete {
			m.UnresolvedBenign++
		} else {
			m.CompleteNegativeBenign++
		}
	case labelAmbiguous:
		m.Ambiguous++
	}
}

func addPositive(m *Metrics, signal, incomplete bool) {
	if signal {
		m.DetectedPositive++
		return
	}

	m.MissedPositive++
	if incomplete {
		m.IncompleteMissedPositive++
	}
}

func finish(m *Metrics) {
	if m.Observations > 0 {
		rate := float64(m.Incomplete) / float64(m.Observations)
		m.IncompleteRate = &rate
	}

	if expected := m.ExpectedRules; expected != nil {
		expected.MatchRate = float64(expected.CasesMatched) / float64(expected.CasesMatched+expected.CasesMissed)
	}

	if n := m.DetectedPositive + m.FalsePositiveBenign; n > 0 {
		v := float64(m.DetectedPositive) / float64(n)
		m.SignalPrecision = &v
	}

	if n := m.DetectedPositive + m.MissedPositive; n > 0 {
		v := float64(m.DetectedPositive) / float64(n)
		m.SignalRecall = &v
	}

	if n := 2*m.DetectedPositive + m.FalsePositiveBenign + m.MissedPositive; n > 0 {
		v := float64(2*m.DetectedPositive) / float64(n)
		m.SignalF1 = &v
	}

	if n := m.FalsePositiveBenign + m.CompleteNegativeBenign; n > 0 && m.UnresolvedBenign == 0 {
		v := float64(m.FalsePositiveBenign) / float64(n)
		m.FalsePositiveRate = &v
	}
}

func scanCase(ctx context.Context, scanner *scout.Scanner, gate *policy.Gate, tc Case, target scout.Target) (Result, report.SemanticReport) {
	start := time.Now()
	run, scanErr := scanner.Scan(ctx, target)
	elapsed := time.Since(start).Nanoseconds()
	evaluation := gate.Evaluate(run, time.Now())

	var analysis report.Analysis
	if len(run.Targets) == 1 {
		analysis = run.Targets[0].Analysis
	}

	result := Result{
		ID:           tc.ID,
		Category:     tc.Category,
		Label:        tc.Label,
		Decision:     string(evaluation.Decision),
		Execution:    execution(run, evaluation, analysis.Validation.Outcomes),
		Completeness: string(analysis.Coverage.Completeness),
		ScanFailed:   scanErr != nil || run.State != report.RunComplete || len(run.Targets) != 1,
		DurationNS:   elapsed,
		Rules:        []string{},
		SourceID:     tc.SourceID,
		Split:        tc.Split,
		Engine:       run.Engine,
	}

	for _, diagnostic := range analysis.Diagnostics {
		if diagnostic.AffectsScope {
			result.ScopeDiagnostics = append(result.ScopeDiagnostics, diagnostic.Code)
		}
	}

	slices.Sort(result.ScopeDiagnostics)
	result.ScopeDiagnostics = slices.Compact(result.ScopeDiagnostics)
	seen := map[string]bool{}

	type occurrence struct {
		rule, path string
		start, end int
	}

	observed := make(map[occurrence]bool, len(analysis.Findings))
	for _, f := range analysis.Findings {
		key := occurrence{f.RuleID, f.Location.Path, f.Location.ByteStart, f.Location.ByteEnd}
		if observed[key] {
			result.DuplicateFindings++
		}

		observed[key] = true

		if !seen[f.RuleID] {
			result.Rules = append(result.Rules, f.RuleID)
			seen[f.RuleID] = true
		}
	}

	if tc.Category == "shell_hooks" {
		result.shellHookCase = ShellHookCase{
			ID: tc.ID, Signals: shellHookSignals(analysis.Findings), Completeness: report.Partial,
			Gaps: []string{"hook_coverage_unavailable"},
		}
		if coverage := analysis.Coverage.ShellHooks; coverage != nil && usableHookCoverage(ctx, run, scanErr) {
			result.shellHookCase.Completeness = coverage.Completeness
			result.shellHookCase.Gaps = coverage.Gaps
		}
	}

	sort.Strings(result.Rules)

	if len(tc.ExpectedRules) > 0 {
		matched := !slices.ContainsFunc(tc.ExpectedRules, func(rule string) bool {
			_, found := slices.BinarySearch(result.Rules, rule)
			return !found
		})
		result.ExpectedRulesMatched = &matched
	}

	return result, analysis.Semantic
}

func execution(run report.Run, evaluation report.Evaluation, outcomes []report.TaskOutcome) Execution {
	e := Execution{
		State:             run.State,
		PolicyDigest:      evaluation.PolicyDigest,
		PolicyReasons:     evaluation.Reasons,
		AdmissionExitCode: policy.Code(report.NewDocument(run, evaluation)),
	}

	for _, outcome := range outcomes {
		if outcome.Status == report.OutcomeUnsupported {
			e.UnsupportedTasks++
		}
	}

	return e
}

func usableHookCoverage(ctx context.Context, run report.Run, err error) bool {
	if ctx.Err() != nil || run.Digest == "" || len(run.Targets) != 1 || (err != nil && !errors.Is(err, scout.ErrIncomplete)) {
		return false
	}

	state := run.Targets[0].State

	return state == report.RunComplete || state == report.RunIncomplete
}

func shellHookSignals(findings []report.Finding) []string {
	var eval, commandText, generated bool

	for _, finding := range findings {
		if finding.Location.HookEvent == "" && len(finding.HookSources) == 0 {
			continue
		}

		switch finding.RuleID {
		case shell.HookEvalRule:
			// A reconstructed body may never run. The execution check records
			// a signal when there is a matching launch of that generated script.
			if finding.Location.Structure != document.OriginGeneratedShell {
				eval = eval || slices.Contains(finding.ContextSignals, check.ShellEval)
				commandText = commandText || slices.Contains(finding.ContextSignals, check.ShellCommandText)
			}
		case shell.HookGeneratedExecutionRule:
			// SH005 also records writes for a later host session. Only a
			// separate use by the hook satisfies the review criterion.
			generated = generated || !slices.Contains(finding.ContextSignals, check.ShellHostEnvironment)
		case javascript.HookShellCommandRule, python.HookShellCommandRule:
			commandText = commandText || slices.Contains(finding.ContextSignals, check.ShellCommandText)
		}
	}

	signals := []string{}
	if eval {
		signals = append(signals, "eval")
	}

	if commandText {
		signals = append(signals, "shell_command_text")
	}

	if generated {
		signals = append(signals, "generated_script_execution")
	}

	return signals
}

func finishGroups(groups map[string]Metrics) {
	for key, m := range groups {
		finish(&m)
		groups[key] = m
	}
}

func validateOfflinePlan(plan report.InspectionPlan) error {
	if plan.Egress.Enabled() {
		return errors.New("corpus evaluation requires offline configuration")
	}

	if plan.HasServiceChecks() {
		return errors.New("evaluate static checks separately from external services")
	}

	return nil
}
