package report

import (
	"bytes"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

func severitySummary(findings []Finding) string {
	counts := map[Severity]int{}
	for _, finding := range findings {
		counts[finding.Severity]++
	}

	return severityCounts(counts)
}

func severityCounts(counts map[Severity]int) string {
	return fmt.Sprintf("%d critical, %d high, %d medium, %d low, %d info",
		counts[Critical], counts[High], counts[Medium], counts[Low], counts[Info])
}

func sortedFindings(findings []Finding) []Finding {
	ordered := append([]Finding(nil), findings...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Severity.Rank() > ordered[j].Severity.Rank() })

	return ordered
}

func humanTargets(run Run) []TargetResult {
	if run.Operation != CompareOperation {
		return run.Targets
	}

	targets := append([]TargetResult(nil), run.Targets...)
	sort.SliceStable(targets, func(i, j int) bool { return targets[i].Role == TargetRoleAfter && targets[j].Role != TargetRoleAfter })

	return targets
}

func approvedFindings(evaluation Evaluation) map[string]struct{} {
	approved := make(map[string]struct{}, len(evaluation.Suppressed))
	for _, entry := range evaluation.Suppressed {
		approved[entry.FindingID] = struct{}{}
	}

	return approved
}

func humanSummary(out *bytes.Buffer, document Document, md bool) {
	quote := strconv.QuoteToASCII
	if md {
		quote = mdCode
	}

	_, _ = fmt.Fprintf(out, "Decision: %s. Execution: %s. Operation: %s.\n\n",
		quote(string(document.Evaluation.Decision)), quote(string(document.Run.State)), quote(string(document.Operation)))
	counts := map[State]int{}
	severities := map[Severity]int{}
	retained, approved := 0, 0

	type occurrence struct{ target, finding string }

	approvals := make(map[occurrence]struct{}, len(document.Evaluation.Suppressed))
	for _, approval := range document.Evaluation.Suppressed {
		approvals[occurrence{approval.TargetID, approval.FindingID}] = struct{}{}
	}

	for _, target := range document.Run.Targets {
		counts[target.State]++
		if document.Operation != CompareOperation || target.Role == TargetRoleAfter {
			for _, finding := range target.Analysis.Findings {
				retained++

				severities[finding.Severity]++
				if _, matched := approvals[occurrence{target.ID, finding.ID}]; matched {
					approved++
				}
			}
		}
	}

	_, _ = fmt.Fprintf(out, "Targets: %d total; %d complete, %d incomplete, %d failed, %d cancelled.\n\n",
		len(document.Run.Targets), counts[RunComplete], counts[RunIncomplete], counts[RunFailed], counts[RunCancelled])

	label := "Findings"
	if document.Operation == CompareOperation {
		label = "Candidate findings"
	}

	_, _ = fmt.Fprintf(out, "%s: %d retained (%s).\n\n", label, retained, severityCounts(severities))
	if approved > 0 {
		_, _ = fmt.Fprintf(out, "Operator-approved occurrences: %d; these remain visible in the findings.\n\n", approved)
	}

	if document.Run.State != RunComplete {
		out.WriteString("The requested inspection did not finish completely. Missing findings cannot establish a clean result.\n\n")
	}

	if md {
		out.WriteString("## Why this decision\n\n")
	} else {
		out.WriteString("Why this decision:\n")
	}

	for _, reason := range document.Evaluation.Reasons {
		_, _ = fmt.Fprintf(out, "- %s (%s).\n", decisionReason(reason), quote(reason))
	}

	if len(document.Evaluation.Reasons) == 0 {
		out.WriteString("No policy reason was supplied by the evaluator.\n")
	}

	out.WriteString("\n")
}

func decisionReason(code string) string {
	switch code {
	case "repository_unavailable":
		return "The repository inventory is unavailable"
	case "repository_indicator_exception":
		return "An operator exception applies to a matching repository indicator"
	case "repository_first_review":
		return "The selected tree declares actions or permissions that have no operator approval"
	case "repository_changes_require_review":
		return "Repository declarations, dependencies or selected files changed"
	case "repository_indicator_match":
		return "A file hash or declared domain exactly matches the operator package"
	case "repository_pack_untrusted_or_expired":
		return "The operator package is missing, different or expired"
	case "repository_approval_mismatch":
		return "This evaluation lacks the matching approved repository state"
	case "incompatible_package_approval":
		return "Package approvals do not authorize a worktree"
	default:
		return scanDecisionReason(code)
	}
}

func scanDecisionReason(code string) string {
	switch code {
	case "invalid_policy":
		return "The selected policy is invalid"
	case "invalid_run":
		return "The inspection report failed validation"
	case "invalid_comparison_roles":
		return "The comparison requires targets in before and after order"
	case "invalid_manifest_signal_severity":
		return "A declaration change has an invalid severity"
	case "invalid_finding_severity":
		return "A finding has an invalid severity"
	case "mcp_declarations_require_review":
		return "Declared MCP servers or tools require manual review"
	case "unresolved_analysis_obligations":
		return "Required analysis tasks remain unresolved"
	case "policy_allowed":
		return "The selected work completed and the evaluated policy allows admission within that scope"
	case "finding_threshold", "severity_threshold":
		return "At least one unsuppressed finding meets the configured blocking threshold"
	case "inspection_incomplete":
		return "Some requested work failed, was cancelled or left a coverage gap"
	case "selected_scope_limitations_require_review":
		return "The conservative coverage policy requires manual review of declared language-analysis limitations"
	case "changed_content_requires_review":
		return "Captured content changed between versions and requires review"
	case "package_approval_hash_matched":
		return "The candidate matches the operator-approved package SHA-256"
	case "package_approval_hash_mismatch":
		return "The candidate SHA-256 differs from the approved package"
	case "package_approval_unverified":
		return "The package approval could not be verified against a complete captured comparison"
	case "manifest_signal_threshold":
		return "A declaration change meets the configured blocking threshold"
	case "manifest_signals_require_review":
		return "Security-relevant declaration changes require manual review"
	case "semantic_proposals_require_review":
		return "The reviewer produced evidence-linked hypotheses that require manual review"
	case "environment_observations_require_review":
		return "The selected environment contains source-linked collision or capability candidates requiring manual review"
	case "previous_semantic_proposals_require_review":
		return "The previous version contains reviewer hypotheses that require manual review"
	case "findings_below_threshold_require_review":
		return "The policy requires manual review of findings below the blocking threshold"
	case "pending_approvals":
		return "The baseline contains pending operator approvals"
	case "baseline_identity_mismatch":
		return "The baseline does not match this engine, profile or rulepack"
	case "baseline_application_failed":
		return "The supplied baseline could not be applied"
	default:
		if code != "" && len(code) <= 128 && strings.Trim(code, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == "" {
			return "Policy reason " + code
		}

		return "Additional policy reason reported by the evaluator"
	}
}

func writeHumanDiagnostics(b *strings.Builder, diagnostics []Diagnostic, md bool) {
	quote := strconv.QuoteToASCII

	prefix := "\n"
	if md {
		quote, prefix = mdCode, "### "
	}

	if groups := groupCoverageDiagnostics(diagnostics); len(groups) > 0 {
		_, _ = fmt.Fprintf(b, "%sCoverage gaps\n\n", prefix)

		for _, group := range groups {
			writeHumanDiagnostic(b, group, quote)
		}

		b.WriteString("\n")
	}

	written := false

	for _, diagnostic := range diagnostics {
		if diagnostic.AffectsScope {
			continue
		}

		if !written {
			_, _ = fmt.Fprintf(b, "%sAnalysis notes\n\n", prefix)
			written = true
		}

		writeHumanDiagnostic(b, []Diagnostic{diagnostic}, quote)
	}

	if written {
		b.WriteString("\n")
	}
}

func groupCoverageDiagnostics(diagnostics []Diagnostic) [][]Diagnostic {
	type key struct{ code, message string }

	var groups [][]Diagnostic

	indices := make(map[key]int)

	for _, diagnostic := range diagnostics {
		if !diagnostic.AffectsScope {
			continue
		}

		warning := key{code: diagnostic.Code, message: diagnostic.Message}

		index, exists := indices[warning]
		if !exists {
			index = len(groups)
			indices[warning] = index

			groups = append(groups, nil)
		}

		groups[index] = append(groups[index], diagnostic)
	}

	return groups
}

func writeHumanDiagnostic(b *strings.Builder, group []Diagnostic, quote func(string) string) {
	first := group[0]
	if len(group) == 1 {
		location := ""
		if first.Path != "" {
			location = " at " + diagnosticLocation(first, quote)
		}

		_, _ = fmt.Fprintf(b, "- %s%s: %s\n", quote(first.Code), location, quote(first.Message))

		return
	}

	_, _ = fmt.Fprintf(b, "- %s ×%d: %s\n", quote(first.Code), len(group), quote(first.Message))
	writeDiagnosticLocations(b, group, "  - ", func(d Diagnostic) string {
		return diagnosticLocation(d, quote)
	})
}

func writeDiagnosticLocations(w io.Writer, group []Diagnostic, bullet string, format func(Diagnostic) string) {
	locations := make(map[string]struct{})

	for _, diagnostic := range group {
		if diagnostic.Path == "" {
			continue
		}

		location := format(diagnostic)
		if _, seen := locations[location]; seen {
			continue
		}

		locations[location] = struct{}{}
		_, _ = fmt.Fprintf(w, "%s%s\n", bullet, location)
	}
}

func diagnosticLocation(d Diagnostic, quote func(string) string) string {
	path := quote(d.Path)
	if d.Line > 0 {
		path += ":" + strconv.Itoa(d.Line)
		if d.Column > 0 {
			path += ":" + strconv.Itoa(d.Column)
		}
	}

	return path
}

func writeValidationSummary(b *strings.Builder, validation ValidationReport, md bool) {
	quote := strconv.QuoteToASCII
	if md {
		quote = mdCode
	}

	_, _ = fmt.Fprintf(b, "Validation tasks: %d planned; %d recorded outcomes; status: %s.\n\n",
		len(validation.Tasks), len(validation.Outcomes), quote(string(validation.Completeness)))
	counts := map[string]int{}

	outcomes := make(map[string]TaskOutcome, len(validation.Outcomes))
	for _, outcome := range validation.Outcomes {
		counts[outcome.Status]++
		outcomes[outcome.TaskID] = outcome
	}

	statuses := make([]string, 0, len(counts))
	for status := range counts {
		statuses = append(statuses, status)
	}

	sort.Strings(statuses)

	for _, status := range statuses {
		_, _ = fmt.Fprintf(b, "Task outcomes %s: %d.\n", quote(status), counts[status])
	}

	b.WriteString("\n")

	for _, task := range validation.Tasks {
		outcome, found := outcomes[task.ID]
		if !task.Required || completedCheck(outcome.Status) {
			continue
		}

		if !found {
			outcome.Status = OutcomeMissing
		}

		_, _ = fmt.Fprintf(b, "- Required task %s", quote(task.Kind))
		if task.AnalyzerID != "" {
			_, _ = fmt.Fprintf(b, " / %s", quote(task.AnalyzerID))
		}

		if task.Path != "" {
			_, _ = fmt.Fprintf(b, " at %s", quote(task.Path))
		}

		_, _ = fmt.Fprintf(b, ": %s", quote(outcome.Status))
		if outcome.Reason != "" {
			_, _ = fmt.Fprintf(b, " (%s)", quote(outcome.Reason))
		}

		b.WriteString(".\n")
	}

	if validation.OmittedTasks > 0 {
		_, _ = fmt.Fprintf(b, "Tasks omitted by the planning limit: %d.\n", validation.OmittedTasks)
	}

	b.WriteString("\n")
}
