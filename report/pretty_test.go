package report_test

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/scout/report"
)

func TestPrettyReportStylesOnlyRendererText(t *testing.T) {
	doc := documentFixture(t, true)
	doc.Run.Targets[0].Label = "untrusted\n\x1b[31m"
	doc.Run.Targets[0].Analysis.Findings[0].Severity = report.High
	doc.Run.Targets[0].Analysis.Diagnostics = []report.Diagnostic{
		{Code: "parser_failed", Message: "Parser did not finish.", Path: "first.md", Line: 4, Column: 9, AffectsScope: true},
		{Code: "parser_failed", Message: "Parser was unavailable.", AffectsScope: true},
		{Code: "parser_failed", Message: "Parser did not finish.", Path: "second.md", AffectsScope: true},
		{Code: "parser_failed", Message: "Parser skipped this file.", Path: "third.md", Line: 8, AffectsScope: true},
		{Code: "parser_failed", Message: "Parser did not finish."},
	}
	analysis := &doc.Run.Targets[1].Analysis
	finding := &analysis.Findings[0]
	finding.Severity = report.Medium
	other := report.Location{
		Path: "helper.go", Coordinates: report.CoordinatesText,
		ByteEnd: 1, StartLine: 3, StartColumn: 1, EndLine: 3, EndColumn: 2,
	}
	analysis.Artifact.Files = append(analysis.Artifact.Files, report.File{Path: other.Path, Kind: "text", Size: 16})
	finding.Trace = []report.TraceStep{
		{Role: report.TraceSource, Location: finding.Location},
		{Role: report.TraceTransform, Location: other},
		{Role: report.TraceSink, Location: finding.Location},
	}
	second := *finding
	second.ID = "second-occurrence"
	second.Location.StartLine, second.Location.EndLine = 7, 7
	second.Trace = nil
	analysis.Findings = append(analysis.Findings, second)

	doc.Run = resealHumanRun(t, doc.Run)
	doc.Evaluation.RunDigest = doc.Run.Digest
	prepared, err := report.Prepare(doc)
	if err != nil {
		t.Fatal(err)
	}

	var plain, colored bytes.Buffer
	if err := prepared.WritePretty(&plain, false, 2); err != nil {
		t.Fatal(err)
	}
	if err := prepared.WritePretty(&colored, true, 2); err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"1 target complete, 1 target incomplete · 1 high finding, 2 medium findings · exit code 2",
		"Execution incomplete. Coverage is incomplete.",
		`"untrusted\n\x1b[31m"`,
		"└─ scout-object:/archive/member.bin\n   └─ HIGH  rule R  ·  bytes[4:10]\n",
		"└─ a b/данные.md\n   ├─ MEDIUM  rule R  ·  :1\n",
		"   └─ MEDIUM  rule R  ·  :7\n",
		"Flow    1 → helper.go:3 → a b/данные.md:1",
		"\nCoverage\n  " + `"untrusted\n\x1b[31m"` + "\n" +
			"    - parser_failed ×2 · Parser did not finish.\n" +
			"      - first.md:4\n      - second.md\n" +
			"    - parser_failed · Parser was unavailable.\n" +
			"    - parser_failed at third.md:8 · Parser skipped this file.\n" +
			"    - CVE lookup disabled.\n  second\n    - CVE lookup disabled.\n",
	} {
		if !strings.Contains(plain.String(), want) {
			t.Errorf("missing %q in:\n%s", want, &plain)
		}
	}
	if strings.Count(plain.String(), "\nCoverage\n") != 1 {
		t.Errorf("expected a single coverage section:\n%s", &plain)
	}
	for _, want := range []string{"\x1b[1;31mBLOCK\x1b[0m", "\x1b[1;31mHIGH\x1b[0m", "\x1b[1;33mMEDIUM\x1b[0m"} {
		if !strings.Contains(colored.String(), want) {
			t.Errorf("missing style %q in:\n%q", want, &colored)
		}
	}
	sgr := regexp.MustCompile("\x1b\\[[0-9;]*m")
	if !bytes.Equal(sgr.ReplaceAll(colored.Bytes(), nil), plain.Bytes()) || strings.ContainsRune(plain.String(), '\x1b') {
		t.Fatal("terminal styling changed the report content or retained a source control character")
	}
}

func TestPrettyFindingsSummaryCountsUnknownSeverity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		levels []report.Severity
		want   string
	}{
		{"empty", nil, "0 findings"},
		{"unknown", []report.Severity{"unexpected\n"}, "1 finding with unknown severity"},
		{
			"mixed",
			[]report.Severity{"", report.Info, report.Medium, report.High, "unexpected", report.Low, report.Critical},
			"1 critical finding, 1 high finding, 1 medium finding, 1 low finding, 1 info finding, 2 findings with unknown severity",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := runFixture()
			a := &run.Targets[0].Analysis
			a.Findings = nil
			for i, level := range tc.levels {
				a.Findings = append(a.Findings, report.Finding{ID: strconv.Itoa(i), Severity: level})
			}

			run = resealHumanRun(t, run)
			prepared, err := report.Prepare(report.NewDocument(run, report.Evaluation{RunDigest: run.Digest, Decision: report.Review}))
			if err != nil {
				t.Fatal(err)
			}

			var out bytes.Buffer
			if err := prepared.WritePretty(&out, false, 1); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), " · "+tc.want+" · exit code 1") {
				t.Errorf("expected %q in %s", tc.want, &out)
			}
		})
	}
}
