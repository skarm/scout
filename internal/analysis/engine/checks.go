package engine

import (
	"context"
	"errors"

	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/validation"
	"github.com/skarm/scout/report"
)

const statusNotPlanned = "not_planned"

func (e *Engine) runCheck(ctx context.Context, a check.Analyzer, rule report.Rule, files []document.File, byPath map[string]document.File, budget int, plan *validation.Ledger) (out outcome) {
	out.check = report.Check{AnalyzerID: rule.ID, Version: rule.Version, Status: report.OutcomeCompleted}

	// Panic text is untrusted and can contain source content. Do not leak it.
	defer func() {
		out.check.Findings = len(out.findings)
		if recover() != nil {
			out.check.Status = report.OutcomeFailed
			out.check.Detail = "Analyzer panic; existing findings retained."
			out.diagnostics = append(out.diagnostics, report.Diagnostic{
				Code:         "analyzer_panic",
				Message:      rule.ID + ": analyzer failed.",
				AffectsScope: true,
			})
		}

		for i := range out.fileStatuses {
			if out.fileStatuses[i] == "running" {
				out.fileStatuses[i] = report.OutcomeFailed
			}
		}
	}()

	out.planFiles(a, rule, files, plan)

	if out.check.FilesTotal == 0 && out.check.Status == report.OutcomeCompleted {
		out.check.Status = report.OutcomeNotApplicable
		return out
	}

	if scoped, ok := a.(interface {
		WithFiles(map[string]document.File) check.Analyzer
	}); ok {
		a = scoped.WithFiles(byPath)
	}

	for i, doc := range files {
		f := doc.Artifact()

		switch out.fileStatuses[i] {
		case report.OutcomeNotApplicable, statusNotPlanned:
			continue
		}

		if err := check.Consume(ctx, 1); err != nil {
			if errors.Is(err, check.ErrOperationLimit) {
				out.operationLimit(i, f.Metadata().Path)
			} else {
				out.cancelCheck(i)
			}

			return out
		}

		var (
			result check.Result
			err    error
		)

		out.fileStatuses[i] = "running"
		result, err = a.Find(ctx, doc, budget-len(out.findings))

		acceptAnalyzerResult(ctx, &out, rule, doc, result, err, byPath, budget, i)

		if out.fileStatuses[i] == report.OutcomeCancelled {
			return out
		}
	}

	out.check.Findings = len(out.findings)

	return out
}

func (out *outcome) operationLimit(index int, path string) {
	if out.check.Status != report.OutcomeFailed {
		out.check.Status = report.OutcomePartial
	}

	out.fileStatuses[index] = report.OutcomePartial
	out.diagnostics = append(out.diagnostics, report.Diagnostic{
		Code:         "operation_limit",
		Path:         path,
		Message:      out.check.AnalyzerID + ": analysis operation budget exhausted.",
		AffectsScope: true,
	})
}

func (out *outcome) cancelCheck(index int) {
	if out.check.Status != report.OutcomeFailed {
		out.check.Status = report.OutcomeCancelled
	}

	out.fileStatuses[index] = report.OutcomeCancelled
}

// A joined analyzer failure must not be hidden by a concurrent cancellation.
func onlyCancellation(err, cause error) bool {
	if cause == nil || err == nil {
		return false
	}

	var joined interface{ Unwrap() []error }
	if !errors.As(err, &joined) {
		return errors.Is(err, cause)
	}

	parts := joined.Unwrap()
	for _, part := range parts {
		if !onlyCancellation(part, cause) {
			return false
		}
	}

	return len(parts) > 0
}

func acceptAnalyzerResult(ctx context.Context, out *outcome, rule report.Rule, doc document.File, result check.Result, err error, byPath map[string]document.File, budget, index int) {
	f := doc.Artifact()

	// Only a standalone quota stop is partial. A joined failure must win.
	limited := err == check.ErrOperationLimit //nolint:errorlint // Exact sentinel by contract.
	if limited {
		out.operationLimit(index, f.Metadata().Path)
	}

	cancelled := err != nil && onlyCancellation(err, ctx.Err())

	failed := err != nil && !limited && !cancelled
	if failed {
		out.check.Status = report.OutcomeFailed
		out.diagnostics = append(out.diagnostics, report.Diagnostic{
			Code:         "analyzer_failed",
			Path:         f.Metadata().Path,
			Message:      rule.ID + ": analyzer returned an error; results are incomplete.",
			AffectsScope: true,
		})
		// A partial result may carry valid evidence from before the failure.
		// Validate and retain it; never silently turn it into an empty result.
	}

	if len(result.Matches) > budget-len(out.findings) {
		out.check.Status = report.OutcomeFailed
		out.diagnostics = append(out.diagnostics, report.Diagnostic{
			Code:         "analyzer_contract",
			Path:         f.Metadata().Path,
			Message:      rule.ID + ": analyzer exceeded its result budget.",
			AffectsScope: true,
		})
		result.Matches = result.Matches[:budget-len(out.findings)]
		failed = true
	}

	valid := out.appendMatches(rule, doc, result.Matches, byPath)

	out.recordLimit(rule.ID, f.Metadata().Path, result)

	switch {
	case failed || !valid:
		out.fileStatuses[index] = report.OutcomeFailed
	case cancelled:
		out.cancelCheck(index)
	case limited || result.Truncated || result.BundleLimited:
		out.fileStatuses[index] = report.OutcomePartial
	default:
		out.fileStatuses[index] = report.OutcomeCompleted
		out.check.FilesDone++
	}
}

func (out *outcome) planFiles(a check.Analyzer, rule report.Rule, files []document.File, plan *validation.Ledger) {
	out.fileStatuses = make([]string, len(files))
	for i := range files {
		out.fileStatuses[i] = report.OutcomeNotRun
	}

	for i, f := range files {
		if !plan.Scheduled(rule.ID, f.Artifact().Metadata().Path) {
			out.fileStatuses[i] = statusNotPlanned
			out.check.Status = report.OutcomePartial

			continue
		}

		if a.AppliesTo(f) {
			out.check.FilesTotal++
		} else {
			out.fileStatuses[i] = report.OutcomeNotApplicable
		}
	}
}

func (out *outcome) appendMatches(rule report.Rule, doc document.File, matches []check.Match, byPath map[string]document.File) bool {
	valid := true

	for _, m := range matches {
		finding, err := makeFinding(rule, doc, m)
		if err == nil {
			err = attachRelated(&finding, m.Related, byPath)
		}

		if err != nil {
			valid = false
			out.check.Status = report.OutcomeFailed
			out.diagnostics = append(out.diagnostics, report.Diagnostic{
				Code:         "invalid_evidence",
				Path:         doc.Artifact().Metadata().Path,
				Message:      rule.ID + ": invalid source coordinates rejected.",
				AffectsScope: true,
			})

			continue
		}

		out.findings = append(out.findings, finding)
	}

	return valid
}

func (out *outcome) recordLimit(id, path string, r check.Result) {
	if !r.Truncated && !r.BundleLimited {
		return
	}

	if out.check.Status != report.OutcomeFailed {
		out.check.Status = report.OutcomePartial
	}

	if r.BundleLimited && !out.bundleGapReported {
		out.bundleGapReported = true
		out.diagnostics = append(out.diagnostics, report.Diagnostic{Code: "bundle_flow_incomplete", Path: path, AnalyzerID: id, Message: id + ": some cross-file bindings or destinations could not be resolved.", AffectsScope: true})
	}

	if !r.Truncated {
		return
	}

	code, message := codeFindingLimit, ": additional matches omitted at the finding budget."
	if r.FlowLimited {
		code, message = "language_flow_incomplete", ": control flow or value bindings could not be fully resolved."
	}

	out.diagnostics = append(out.diagnostics, report.Diagnostic{Code: code, Path: path, Message: id + message, AffectsScope: true})
}
