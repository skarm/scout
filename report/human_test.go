package report_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/skarm/scout/report"
)

func TestHumanReportsExplainDecisionAndConcreteCoverageGaps(t *testing.T) {
	d := documentFixture(t, true)
	a := &d.Run.Targets[0].Analysis
	a.Diagnostics = []report.Diagnostic{{
		Code: "parser_failed", Path: "source.py", Message: "Python syntax could not be parsed.", AffectsScope: true, Line: 7, Column: 4,
	}, {
		Code: "parser_failed", Path: "different.py", Message: "Parser was unavailable.", AffectsScope: true, Line: 9,
	}, {
		Code: "parser_failed", Path: "other.py", Message: "Python syntax could not be parsed.", AffectsScope: true,
	}, {
		Code: "go_semantics_limited", Path: "handler.go", Message: "Cross-file flows are outside the selected analysis.",
	}}
	a.Validation = report.ValidationReport{
		Completeness: report.Partial,
		Tasks: []report.AnalysisTask{
			{ID: "required", Kind: "syntax", Path: "source.py", Required: true},
			{ID: "optional", Kind: "optional_fixture", Required: false},
		},
		Outcomes: []report.TaskOutcome{
			{TaskID: "required", Status: report.OutcomeUnsupported, Reason: "backend_unavailable"},
			{TaskID: "optional", Status: report.OutcomeDisabled},
		},
	}
	d.Run.Problems = []report.Problem{{Code: "inspection_incomplete", Phase: "scan", Message: "A required backend was unavailable."}}
	d.Run = resealHumanRun(t, d.Run)
	d.Evaluation.RunDigest = d.Run.Digest
	d.Evaluation.Reasons = []string{"finding_threshold", "inspection_incomplete", "custom_policy_reason"}

	before, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}

	for _, format := range []report.Format{report.Text, report.Markdown} {
		var out bytes.Buffer
		if err := report.Write(&out, format, d); err != nil {
			t.Fatal(err)
		}

		text := out.String()
		group := "- \"parser_failed\" ×2: \"Python syntax could not be parsed.\"\n  - \"source.py\":7:4\n  - \"other.py\"\n" +
			"- \"parser_failed\" at \"different.py\":9: \"Parser was unavailable.\"\n"
		if format == report.Markdown {
			group = strings.ReplaceAll(group, "\"", "`")
		}
		if !strings.Contains(text, group) {
			t.Errorf("%s omitted the grouped warning and its source locations", format)
		}

		for _, required := range []string{
			"2 retained (2 critical", "1 complete, 1 incomplete", "Operator-approved occurrences: 1",
			"meets the configured blocking threshold", "custom_policy_reason", "Operator approved",
			"A required backend was unavailable.", "Coverage gaps", "source.py", ":7:4", "Python syntax could not be parsed.",
			"Analysis notes", "handler.go", "Cross-file flows", "Required task", "backend_unavailable",
		} {
			if !strings.Contains(text, required) {
				t.Errorf("%s omitted %q", format, required)
			}
		}

		if strings.Contains(text, "optional_fixture") {
			t.Fatal("an intentionally disabled optional task was reported as a required gap")
		}
		if !appearsBefore(text, "Static findings", "Inspection details") {
			t.Fatal("findings are still buried after inspection metadata")
		}
		if format == report.Markdown && (strings.Count(text, "\n# ") != 0 || strings.Contains(text, "# Scout security review")) {
			t.Fatal("per-target output starts a second top-level document")
		}
	}

	after, err := json.Marshal(d)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("human formatting mutated the caller's document")
	}
}

func TestHumanReportsPrioritizeSevereFindings(t *testing.T) {
	a := sample()
	low := a.Findings[0]
	low.ID, low.Severity, low.Message = "low-finding", report.Low, "Low priority finding"
	a.Findings[0].Message = "Critical priority finding"
	a.Findings = append([]report.Finding{low}, a.Findings...)
	d, err := sampleDocument(a)
	if err != nil {
		t.Fatal(err)
	}

	for _, format := range []report.Format{report.Text, report.Markdown} {
		var out bytes.Buffer
		if err := report.Write(&out, format, d); err != nil {
			t.Fatal(err)
		}

		if !appearsBefore(out.String(), "Critical priority finding", "Low priority finding") {
			t.Fatal("a low-severity finding preceded a critical finding")
		}
	}

	if d.Run.Targets[0].Analysis.Findings[0].ID != "low-finding" {
		t.Fatal("rendering reordered sealed evidence")
	}
}

func TestHumanReportsTreatCachedRequiredTasksAsFinished(t *testing.T) {
	a := sample()
	a.Validation = report.ValidationReport{
		Completeness: report.Complete,
		Tasks:        []report.AnalysisTask{{ID: "cached-task", Kind: "cached_check", Required: true}},
		Outcomes:     []report.TaskOutcome{{TaskID: "cached-task", Status: report.OutcomeCached}},
	}
	d, err := sampleDocument(a)
	if err != nil {
		t.Fatal(err)
	}

	for _, format := range []report.Format{report.Text, report.Markdown} {
		var out bytes.Buffer
		if err := report.Write(&out, format, d); err != nil {
			t.Fatal(err)
		}

		if !strings.Contains(out.String(), "cached") || strings.Contains(out.String(), "Required task") {
			t.Fatalf("%s reported a cached result as unfinished work", format)
		}
	}
}

func TestComparisonSummaryCountsCandidateFindings(t *testing.T) {
	d := comparisonDocument(t)
	previous := d.Run.Targets[0].Analysis.Findings[0]
	previous.ID = "previous-only"
	d.Run.Targets[0].Analysis.Findings = append(d.Run.Targets[0].Analysis.Findings, previous)
	d.Run = resealHumanRun(t, d.Run)
	d.Evaluation.RunDigest = d.Run.Digest
	for _, format := range []report.Format{report.Text, report.Markdown} {
		var out bytes.Buffer
		if err := report.Write(&out, format, d); err != nil {
			t.Fatal(err)
		}

		if !strings.Contains(out.String(), "Candidate findings: 1 retained") || strings.Contains(out.String(), "Candidate findings: 3") {
			t.Fatal("previous-version findings inflated the candidate summary")
		}
		if !appearsBefore(out.String(), "Target 1:", "Target 0:") {
			t.Fatal("previous-version details obscure the candidate findings")
		}
	}
	if d.Run.Targets[0].Role != "before" {
		t.Fatal("human target ordering mutated the sealed run")
	}
}

func TestAssessmentLiteralsFollowOutputFormat(t *testing.T) {
	d := documentFixture(t, true)
	d.Run.Targets[0].Analysis.Coverage.Assessment = &report.Assessment{
		Gaps: []report.AnalysisGap{{
			Area: "input", Reason: "unresolved", Path: "a`b\nfile", Start: 2, End: 6,
		}},
		Disabled: []string{"example", "[link](x)\x1b"},
	}
	d.Run = resealHumanRun(t, d.Run)
	d.Evaluation.RunDigest = d.Run.Digest

	for _, tc := range []struct {
		format report.Format
		gap    string
		checks string
	}{
		{report.Text, "\"input\" \"unresolved\" \"a`b\\nfile\" [2,6)", `["example" "[link](x)\x1b"]`},
		{report.Markdown, "`input` `unresolved` ``a`b\\nfile`` [2,6)", "[`example` `[link](x)\\x1b`]"},
	} {
		var out bytes.Buffer
		if err := report.Write(&out, tc.format, d); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), tc.gap) || !strings.Contains(out.String(), "Unselected checks: "+tc.checks) {
			t.Errorf("%s lost or misquoted assessment details: %s", tc.format, out.String())
		}
	}
}

func TestMarkdownKeepsReadableUnicodeAndEscapesControls(t *testing.T) {
	d := documentFixture(t, false)
	d.Run.Targets[0].Label = "навык\u202e<script>\x1b[31m"
	var out bytes.Buffer
	if err := report.Write(&out, report.Markdown, d); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(out.String(), "`навык\\u202e<script>\\x1b[31m`") {
		t.Fatal("readable Unicode or code-wrapped label was lost")
	}
	if strings.Contains(out.String(), "\u202e") || bytes.Contains(out.Bytes(), []byte{0x1b}) {
		t.Fatal("Markdown contains an unescaped directional or terminal control")
	}
}

func TestMarkdownUsesCodeSpansAndHeadings(t *testing.T) {
	cases := []struct {
		name, path, code string
	}{
		{"unicode", "навык/README.md", "`навык/README.md`"},
		{"backticks", "one`two``three.md", "```one`two``three.md```"},
		{"edge_backticks", "`name`", "`` `name` ``"},
		{"edge_spaces", " name ", "`  name  `"},
		{"spaces_only", "   ", "`   `"},
		{"markup", "[link](https://example.invalid) <img src=x>", "`[link](https://example.invalid) <img src=x>`"},
		{"html_entity", "a&amp;b.md", "`a&amp;b.md`"},
		{"empty_value", "", "`\"\"`"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := documentFixture(t, false)
			d.Run.Targets[0].Analysis.Findings[0].Location.Path = tc.path
			d.Run = resealHumanRun(t, d.Run)
			d.Evaluation.RunDigest = d.Run.Digest

			var out bytes.Buffer
			if err := report.Write(&out, report.Markdown, d); err != nil {
				t.Fatal(err)
			}

			if !strings.Contains(out.String(), "Location: "+tc.code+",") {
				t.Fatalf("path did not remain literal in a code span: %s", out.String())
			}
			if !strings.Contains(out.String(), "\n### Inspection details\n\n") ||
				!strings.Contains(out.String(), "\n### Limits of this result\n\n") {
				t.Fatal("inspection details or limitations lack a Markdown heading")
			}
			for _, tag := range []string{"<code>", "</code>", "<details>", "</details>", "<summary>", "</summary>"} {
				if strings.Contains(out.String(), tag) {
					t.Fatalf("Markdown still uses HTML formatting: %s", tag)
				}
			}
		})
	}
}

func resealHumanRun(t *testing.T, run report.Run) report.Run {
	t.Helper()
	sealed, err := report.SealRun(run)
	if err != nil {
		t.Fatal(err)
	}

	return sealed
}

func TestDecisionReasonsInPrettyAndPR(t *testing.T) {
	d := comparisonDocument(t)
	d.Run.Comparison.Capabilities = &report.CapabilityDelta{}
	d.Run = resealHumanRun(t, d.Run)
	d.Evaluation.RunDigest = d.Run.Digest
	summary, err := report.NewPRSummary("demo/repo@"+strings.Repeat("a", 40), "")
	if err != nil {
		t.Fatal(err)
	}
	for code, want := range map[string]string{
		"mcp_declarations_require_review":  "MCP servers",
		"unresolved_analysis_obligations":  "analysis tasks",
		"repository_indicator_exception":   "operator exception",
		"repository_unavailable":           "repository inventory",
		"invalid_policy":                   "policy is invalid",
		"invalid_run":                      "report failed validation",
		"invalid_comparison_roles":         "before and after",
		"invalid_manifest_signal_severity": "declaration change has an invalid severity",
		"invalid_finding_severity":         "finding has an invalid severity",
		"future_reason":                    "future_reason",
	} {
		d.Evaluation.Reasons = []string{code}
		p, err := report.Prepare(d)
		if err != nil {
			t.Fatal(err)
		}
		var pretty, pr bytes.Buffer
		if err = p.WritePretty(&pretty, false, 2); err != nil {
			t.Fatal(err)
		}
		if err = p.WritePRSummary(&pr, summary); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(pretty.String(), want) || !strings.Contains(pr.String(), want) {
			t.Errorf("missing reason %s in pretty or PR summary", code)
		}
	}
}

func TestSealRejectsDanglingFindingReferences(t *testing.T) {
	for _, link := range []bool{false, true} {
		d := documentFixture(t, true)
		a := &d.Run.Targets[0].Analysis
		if link {
			a.Findings[0].SignatureLinks = []report.SignatureLink{{FindingID: "absent"}}
		} else {
			a.Semantic.Assessments = []report.SemanticAssessment{{FindingID: "absent"}}
		}
		if _, err := report.SealRun(d.Run); err == nil || !strings.Contains(err.Error(), "missing finding") {
			t.Fatalf("link %t: %v", link, err)
		}
	}
}

func appearsBefore(text, first, second string) bool {
	before, _, found := strings.Cut(text, second)
	return found && strings.Contains(before, first)
}
