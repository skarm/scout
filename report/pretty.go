package report

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// WritePretty renders a compact report with optional ANSI styling. The caller
// supplies the exit code for the evaluated run.
func (p PreparedDocument) WritePretty(w io.Writer, color bool, exitCode int) error {
	if p.document == nil {
		return errors.New("unprepared report")
	}

	if w == nil {
		return errors.New("nil report writer")
	}

	out := prettyReport{color: color}
	out.write(*p.document, exitCode)

	return writeDocumentBytes(w, out.Bytes())
}

type prettyReport struct {
	bytes.Buffer
	color bool
}

const (
	prettyBold  = "1"
	prettyDim   = "2"
	prettyRed   = "1;31"
	prettyAmber = "1;33"
	prettyGreen = "1;32"
	prettyCyan  = "1;36"
)

func (out *prettyReport) style(value, sgr string) string {
	if !out.color {
		return value
	}

	return "\x1b[" + sgr + "m" + value + "\x1b[0m"
}

func (out *prettyReport) write(doc Document, exitCode int) {
	run := doc.Run

	title := "Scout " + string(doc.Operation)
	if run.Plan.Name != "" {
		title += " · " + prettyLiteral(run.Plan.Name)
	}

	decision := doc.Evaluation.Decision
	_, _ = fmt.Fprintf(out, "%s  %s\n", out.style(fmt.Sprintf("%-38s", title), prettyBold),
		out.style(strings.ToUpper(string(decision)), prettyDecisionStyle(decision)))
	_, _ = fmt.Fprintf(out, "%s · %s · exit code %d\n", prettyTargetsSummary(run), prettyFindingsSummary(run), exitCode)

	if run.State != RunComplete {
		_, _ = fmt.Fprintf(out, "\nExecution %s. Coverage is incomplete.\n", run.State)
	}

	if delta := run.Comparison; delta != nil {
		_, _ = fmt.Fprintf(out, "\nChanges    %d introduced, %d persistent, %d unobserved findings\n",
			delta.Counts.IntroducedFindings, delta.Counts.PersistentFindings, delta.Counts.UnobservedFindings)
	}

	if env := run.Environment; env != nil {
		_, _ = fmt.Fprintf(out, "\nEnvironment  %d relationship candidates · coverage %s\n", len(env.Observations), prettyLiteral(string(env.Completeness)))
	}

	targets := humanTargets(run)
	for _, target := range targets {
		out.target(target, approvedFindings(targetEvaluation(doc, target)))
	}

	out.coverage(targets)
	_ = out.WriteByte('\n')

	for i, reason := range doc.Evaluation.Reasons {
		label := "          "
		if i == 0 {
			label = out.style("Policy", prettyDim) + "    "
		}

		_, _ = fmt.Fprintf(out, "%s%s.\n", label, prettyPolicyReason(reason))
	}

	for _, problem := range run.Problems {
		_, _ = fmt.Fprintf(out, "%s %s · %s\n", out.style("Problem", prettyDim),
			prettyLiteral(problem.Code), prettyLiteral(problem.Message))
	}
}

func prettyDecisionStyle(decision Decision) string {
	switch decision {
	case Block:
		return prettyRed
	case Review:
		return prettyAmber
	default:
		return prettyGreen
	}
}

func prettyPolicyReason(reason string) string {
	switch reason {
	case "finding_threshold", "severity_threshold":
		return "A finding meets the configured blocking threshold"
	case "selected_scope_limitations_require_review":
		return "Declared language-analysis limits require manual review"
	default:
		return decisionReason(reason)
	}
}

func prettySeverityStyle(severity Severity) string {
	switch severity {
	case Critical, High:
		return prettyRed
	case Medium:
		return prettyAmber
	default:
		return prettyCyan
	}
}

func prettyTargetsSummary(run Run) string {
	counts := make(map[State]int)
	for _, target := range run.Targets {
		counts[target.State]++
	}

	var parts []string

	for _, state := range []State{RunComplete, RunIncomplete, RunFailed, RunCancelled} {
		if count := counts[state]; count > 0 {
			parts = append(parts, fmt.Sprintf("%s %s", prettyCount(count, "target"), state))
		}
	}

	return strings.Join(parts, ", ")
}

func prettyFindingsSummary(run Run) string {
	counts := make(map[Severity]int)
	unknown := 0

	for _, target := range run.Targets {
		if run.Operation == CompareOperation && target.Role != TargetRoleAfter {
			continue
		}

		for _, finding := range target.Analysis.Findings {
			if finding.Severity.Rank() < 0 {
				unknown++

				continue
			}

			counts[finding.Severity]++
		}
	}

	label := "finding"
	if run.Operation == CompareOperation {
		label = "candidate finding"
	}

	var parts []string

	for _, severity := range []Severity{Critical, High, Medium, Low, Info} {
		if count := counts[severity]; count > 0 {
			parts = append(parts, prettyCount(count, string(severity)+" "+label))
		}
	}

	if unknown > 0 {
		parts = append(parts, prettyCount(unknown, label)+" with unknown severity")
	}

	if len(parts) == 0 {
		return "0 " + label + "s"
	}

	return strings.Join(parts, ", ")
}

func prettyCount(count int, label string) string {
	if count != 1 {
		label += "s"
	}

	return fmt.Sprintf("%d %s", count, label)
}

func prettyTargetLabel(target TargetResult) string {
	label := prettyLiteral(target.Label)
	if label == "" {
		label = prettyLiteral(target.ID)
	}

	if target.Role != "" {
		label = prettyLiteral(target.Role) + " · " + label
	}

	return label
}

func (out *prettyReport) target(target TargetResult, approved map[string]struct{}) {
	label := out.style(prettyTargetLabel(target), prettyBold)
	if target.State != RunComplete {
		label += " · " + out.style(string(target.State), prettyAmber)
	}

	_, _ = fmt.Fprintf(out, "\n%s\n", label)
	out.targetFindings(target.Analysis, approved)
}

type prettyFile struct {
	path     string
	findings []Finding
}

func (out *prettyReport) targetFindings(analysis Analysis, approved map[string]struct{}) {
	if len(analysis.Findings) == 0 {
		_, _ = fmt.Fprintln(out, out.style("└─ ", prettyDim)+"No retained static findings")
		return
	}

	guides := ruleGuides(analysis.Rules)
	if analysis.Artifact.SourceKind == "file" && len(analysis.Extraction.Objects) == 0 {
		out.findings("", "", sortedFindings(analysis.Findings), guides, approved)
		return
	}

	// Preserve the severity order of each file's highest finding.
	var files []prettyFile

	indices := make(map[string]int)

	for _, finding := range sortedFindings(analysis.Findings) {
		path := finding.Location.Path

		i, exists := indices[path]
		if !exists {
			i = len(files)
			indices[path] = i
			files = append(files, prettyFile{path: path})
		}

		files[i].findings = append(files[i].findings, finding)
	}

	for i, file := range files {
		branch, indent := prettyBranch(i == len(files)-1)
		_, _ = fmt.Fprintf(out, "%s%s\n", out.style(branch, prettyDim), prettyLiteral(file.path))
		out.findings(indent, file.path, file.findings, guides, approved)
	}
}

func (out *prettyReport) findings(prefix, filePath string, findings []Finding, guides map[string]*Guidance, approved map[string]struct{}) {
	for i, finding := range findings {
		branch, indent := prettyBranch(i == len(findings)-1)
		severity := prettyLiteral(strings.ToUpper(string(finding.Severity)))

		location := prettyLocation(finding.Location, filePath)
		if filePath != "" && finding.Location.Coordinates != CoordinatesBytes {
			location = ":" + location
		}

		_, _ = fmt.Fprintf(out, "%s%s  rule %s  ·  %s\n", out.style(prefix+branch, prettyDim),
			out.style(severity, prettySeverityStyle(finding.Severity)), prettyLiteral(finding.RuleID), location)
		detail := out.style(prefix+indent, prettyDim)
		_, _ = fmt.Fprintf(out, "%s%s\n", detail, prettyLiteral(finding.Message))

		if len(finding.Trace) > 0 {
			_, _ = fmt.Fprintf(out, "%s%s    %s\n", detail, out.style("Flow", prettyDim), prettyTrace(finding.Trace, filePath))
		}

		if guide := guides[finding.RuleID]; guide != nil && guide.Remediation != "" {
			_, _ = fmt.Fprintf(out, "%s%s  %s\n", detail, out.style("Review", prettyDim), prettyLiteral(guide.Remediation))
		}

		if _, ok := approved[finding.ID]; ok {
			_, _ = fmt.Fprintf(out, "%sOperator approved\n", detail)
		}
	}
}

func prettyBranch(last bool) (branch, indent string) {
	if last {
		return "└─ ", "   "
	}

	return "├─ ", "│  "
}

func prettyLocation(loc Location, shownPath string) string {
	path := ""
	if loc.Path != shownPath {
		path = prettyLiteral(loc.Path)
	}

	if loc.Coordinates == CoordinatesBytes {
		if path != "" {
			path += " "
		}

		return fmt.Sprintf("%sbytes[%d:%d]", path, loc.ByteStart, loc.ByteEnd)
	}

	if path != "" {
		return fmt.Sprintf("%s:%d", path, loc.StartLine)
	}

	return strconv.Itoa(loc.StartLine)
}

func prettyTrace(trace []TraceStep, path string) string {
	parts := make([]string, 0, len(trace))

	var lastLine int

	for _, step := range trace {
		loc := step.Location
		if len(parts) != 0 && loc.Coordinates != CoordinatesBytes && loc.Path == path && loc.StartLine == lastLine {
			continue
		}

		parts = append(parts, prettyLocation(loc, path))
		path, lastLine = loc.Path, loc.StartLine
	}

	return strings.Join(parts, " → ")
}

func (out *prettyReport) coverage(targets []TargetResult) {
	if len(targets) == 0 {
		return
	}

	_, _ = fmt.Fprintf(out, "\n%s\n", out.style("Coverage", prettyBold))

	for _, target := range targets {
		indent := "  "
		if len(targets) > 1 {
			_, _ = fmt.Fprintf(out, "%s%s\n", indent, out.style(prettyTargetLabel(target), prettyBold))

			indent += "  "
		}

		out.coverageEntries(target.Analysis, indent)
	}
}

func (out *prettyReport) coverageEntries(analysis Analysis, indent string) {
	bullet := out.style(indent+"- ", prettyDim)
	out.coverageWarnings(analysis.Diagnostics, bullet, out.style(indent+"  - ", prettyDim))

	if advisory := analysis.Vulnerabilities; advisory.Enabled {
		_, _ = fmt.Fprintf(out, "%sAdvisory lookup %s · matches: %d\n", bullet,
			prettyLiteral(string(advisory.Completeness)), len(advisory.Matches))
	} else {
		_, _ = fmt.Fprintf(out, "%sCVE lookup disabled.\n", bullet)
	}

	if semantic := analysis.Semantic; semantic.Enabled {
		_, _ = fmt.Fprintf(out, "%sSemantic review %s · %s\n", bullet,
			prettyLiteral(string(semantic.Completeness)), prettyCount(len(semantic.Proposals), "proposal"))
	}
}

func (out *prettyReport) coverageWarnings(diagnostics []Diagnostic, bullet, pathBullet string) {
	for _, group := range groupCoverageDiagnostics(diagnostics) {
		first := group[0]

		label := prettyLiteral(first.Code)
		if count := len(group); count > 1 {
			label += fmt.Sprintf(" ×%d", count)
		} else if first.Path != "" {
			label += " at " + prettyDiagnosticLocation(first)
		}

		_, _ = fmt.Fprintf(out, "%s%s · %s\n", bullet, label, prettyLiteral(first.Message))
		if len(group) > 1 {
			writeDiagnosticLocations(out, group, pathBullet, prettyDiagnosticLocation)
		}
	}
}

func prettyDiagnosticLocation(d Diagnostic) string {
	path := prettyLiteral(d.Path)
	if d.Line > 0 {
		return path + ":" + strconv.Itoa(d.Line)
	}

	return path
}

// Keep source-derived strings on one line and escape terminal control bytes.
func prettyLiteral(value string) string {
	if !utf8.ValidString(value) || strings.ContainsFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return strconv.Quote(value)
	}

	return value
}
