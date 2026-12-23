package analyzer

import (
	"context"

	"github.com/skarm/scout/internal/analysis/analysisbudget"
	"github.com/skarm/scout/internal/analysis/bundle"
	"github.com/skarm/scout/internal/analysis/configuration"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/languages/shell"
	"github.com/skarm/scout/internal/analysis/supplychain"
	"github.com/skarm/scout/report"
)

// PreparedChecks keeps the selected checks and their shared limits together
// while the host assigns configuration scopes to the frozen documents.
type PreparedChecks struct {
	checks     []Analyzer
	candidates int
	operations uint64
}

// Prepare derives source units and observations before freezing the documents.
// The caller can then apply host scopes and collect environment facts.
func Prepare(ctx context.Context, checks []Analyzer, docs []document.File, candidates int, operations uint64) ([]document.File, PreparedChecks) {
	docs = PrepareGeneratedShellWithin(ctx, checks, docs, operations)
	docs, checks = PrepareDerivedWithin(ctx, checks, docs, candidates, operations)
	checks = BindLanguage(ctx, checks, docs, candidates, operations)
	docs, checks = prepareShellPatterns(ctx, checks, docs, candidates, operations)

	return document.Freeze(docs), PreparedChecks{checks: checks, candidates: candidates, operations: operations}
}

// Bind attaches scope-dependent observations and returns the operation share
// for each independent check. A positive run limit can yield a zero share.
func (p PreparedChecks) Bind(ctx context.Context, docs []document.File, extraction report.ExtractionReport, graph report.ComponentGraph, effects ...*bundle.PythonEffects) ([]Analyzer, uint64) {
	checks := configuration.Bind(ctx, p.checks, docs, extraction)
	checks = bundle.Bind(phaseQuota(ctx, checks, bundle.Consumers(checks), p.operations), checks, docs, extraction, p.candidates, effects...)
	checks = BindGraph(checks, docs, graph)
	// Count consumers before Python replaces them with their bound projections.
	share := operationShare(checks, p.operations)

	return bindPython(ctx, checks, docs, p.candidates, p.operations), share
}

func generatedShellConsumers(checks []Analyzer) int {
	for _, a := range checks {
		_, pattern := a.(shellPatternConsumer)
		if shell.IsCheck(a) || pattern {
			return 1
		}
	}

	return 0
}

// PrepareGeneratedShellWithin admits mapped shell scripts under the same parser
// budget as their enclosing documents and before the shell facts are collected.
func PrepareGeneratedShellWithin(ctx context.Context, checks []Analyzer, docs []document.File, operations uint64) []document.File {
	if generatedShellConsumers(checks) == 0 {
		return docs
	}

	ctx = phaseQuota(ctx, checks, 1, operations)

	out := append([]document.File(nil), docs...)
	remainingBytes := document.MaxScanBytes

	for i, doc := range out {
		out[i] = prepareGeneratedShell(ctx, doc, &remainingBytes)
	}

	return out
}

func prepareGeneratedShell(ctx context.Context, doc document.File, remainingBytes *int) document.File {
	const maxGenerations = 4

	for start, generation := 0, 0; ; generation++ {
		units := doc.Units()
		if start == len(units) {
			return doc
		}

		remaining := document.MaxRegions - len(units)
		if generation == maxGenerations {
			remaining = 0
		}

		recovery := shell.RecoverGeneratedShellIn(ctx, units[start:], remaining, *remainingBytes)
		for _, view := range recovery.Views {
			*remainingBytes -= len(view.Text())
		}

		doc = doc.WithGeneratedShell(ctx, recovery.Views, recovery.Gaps, recovery.Issues...)
		doc = doc.WithGeneratedShellExecutions(recovery.Executions, recovery.ExecutionLimited)

		if len(recovery.Views) == 0 {
			return doc
		}

		start = len(units)
	}
}

// PrepareDerivedWithin assigns the source declaration prepass its share of the run quota.
func PrepareDerivedWithin(ctx context.Context, checks []Analyzer, docs []document.File, candidates int, operations uint64) ([]document.File, []Analyzer) {
	consumers := supplychain.SourceConsumers(checks)
	if consumers == 0 {
		return docs, checks
	}

	return supplychain.PrepareSources(phaseQuota(ctx, checks, consumers, operations), checks, docs, candidates)
}

// OperationTasks is the single allocation model for shared preparation and
// independent rule projections. Each phase receives disjoint deterministic
// shares; nested contexts never accidentally reset or multiply a run's quota.
func OperationTasks(checks []Analyzer) int {
	tasks := len(checks) + pythonConsumerCount(checks) + LanguageConsumers(checks) + supplychain.SourceConsumers(checks) + bundle.Consumers(checks) + generatedShellConsumers(checks)
	if n := shellPatternConsumers(checks); n > 0 {
		tasks += n + 1
	}

	return tasks
}

func operationShare(checks []Analyzer, operations uint64) uint64 {
	if operations == 0 || len(checks) == 0 {
		return 0
	}

	return operations / uint64(OperationTasks(checks)) //nolint:gosec // G115: each selected check contributes at least one task.
}

func phaseQuota(ctx context.Context, checks []Analyzer, consumers int, operations uint64) context.Context {
	if operations == 0 {
		return ctx
	}

	return analysisbudget.WithLimit(ctx, operationShare(checks, operations)*uint64(consumers)) //nolint:gosec // G115: phase counts are nonnegative bounded analyzer counts.
}
