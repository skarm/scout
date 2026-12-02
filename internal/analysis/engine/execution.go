package engine

import (
	"context"
	"sync"

	"github.com/skarm/scout/internal/analysis/analysisbudget"
	"github.com/skarm/scout/internal/analysis/analyzer"
	"github.com/skarm/scout/internal/analysis/bundle"
	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/configuration"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/harness"
	"github.com/skarm/scout/internal/analysis/hooktrace"
	"github.com/skarm/scout/internal/analysis/validation"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/capture/extract"
	"github.com/skarm/scout/report"
)

type execution struct {
	engine                        *Engine
	ctx                           context.Context
	snapshot                      artifact.Snapshot
	options                       RunOptions
	files                         []artifact.File
	documents                     []document.File
	graph                         report.ComponentGraph
	hookSources                   hooktrace.Sources
	expanded                      extract.Result
	inputs                        []report.File
	checks                        []check.Analyzer
	ledger                        *validation.Ledger
	results                       []outcome
	collector                     *findingCollector
	byPath                        map[string]document.File
	fileIndex                     map[string]int
	operationTasks, capturedCount int
	analysis                      report.Analysis

	collectWorkflows, hasWorkflows bool
}

func (run *execution) prepare() error {
	var environmentOperations uint64
	if run.options.Environment != nil {
		environmentOperations = run.options.MaxOperations / 4
		run.options.MaxOperations -= environmentOperations
	}

	files := run.snapshot.Files()
	capturedCount := len(files)

	expanded, extractionErr := extract.Expand(run.ctx, files, run.options.Extraction)
	if extractionErr != nil && run.ctx.Err() == nil {
		return extractionErr
	}

	files = append(files, expanded.Files...)
	documents := document.PrepareAllForHarness(run.ctx, files, run.engine.registry, run.options.Harness.Host, expanded.Report)
	graph, documents, hookSources := harness.DiscoverWithHookSources(run.ctx, run.snapshot.Metadata().Files, documents, expanded.Report, run.options.Harness)

	candidates := run.options.Limits.MaxFindings
	if run.options.MatchLimit > 0 {
		candidates = run.options.MatchLimit
	}

	documents = analyzer.PrepareGeneratedShellWithin(run.ctx, run.engine.analyzers, documents, run.options.MaxOperations)
	documents, preparedChecks := analyzer.PrepareDerivedWithin(run.ctx, run.engine.analyzers, documents, candidates, run.options.MaxOperations)
	preparedChecks = analyzer.BindLanguage(run.ctx, preparedChecks, documents, candidates, run.options.MaxOperations)
	documents, preparedChecks = analyzer.PrepareShellPatternsWithin(run.ctx, preparedChecks, documents, candidates, run.options.MaxOperations)
	documents = document.Freeze(documents)

	documents = harness.ApplyConfigScopes(documents, graph)
	if run.options.Environment != nil {
		*run.options.Environment = bundle.CollectSurface(run.ctx, documents, expanded.Report, environmentOperations, run.options.Environment.IncludeCapabilityDetails)
	}

	checks := configuration.Bind(run.ctx, preparedChecks, documents, expanded.Report)
	checks = analyzer.BindBundle(run.ctx, checks, documents, expanded.Report, candidates, run.options.MaxOperations)
	checks = analyzer.BindGraph(checks, documents, graph)
	operationTasks := analyzer.OperationTasks(checks)
	checks = analyzer.BindPython(run.ctx, checks, documents, candidates, run.options.MaxOperations)

	inputs := make([]report.File, len(files))
	for i, f := range files {
		inputs[i] = f.Metadata()
	}

	ledger := validation.NewWithSemantic(inputs, run.engine.rules, graph, run.options.Semantic.Enabled)

	results := make([]outcome, len(run.engine.analyzers))
	for i, rule := range run.engine.rules {
		results[i].check = report.Check{AnalyzerID: rule.ID, Version: rule.Version, Status: report.OutcomeCancelled}
	}

	collector := newFindingCollector(run.options.Limits.MaxFindings)
	run.files, run.documents, run.graph, run.expanded = files, documents, graph, expanded
	run.hookSources = hookSources
	run.inputs, run.checks, run.ledger = inputs, checks, ledger
	run.results, run.collector, run.operationTasks, run.capturedCount = results, collector, operationTasks, capturedCount

	run.byPath = make(map[string]document.File, len(documents))
	for i, doc := range documents {
		if run.collectWorkflows && i < capturedCount && doc.HasWorkflowFences() {
			run.hasWorkflows = true
		}

		run.byPath[doc.Artifact().Metadata().Path] = doc
	}

	return nil
}

func (run *execution) executeChecks() {
	var done <-chan struct{}
	if run.options.Slots != nil {
		done = run.ctx.Done()
	}

	var findings sync.Mutex

	execute := func(i int) {
		out, accepted := run.executeCheck(i, done)
		if !accepted {
			return
		}

		// Workers own disjoint result slots. Merge only findings under the
		// lock so each worker releases its evidence before running another check.
		if len(out.findings) > 0 {
			findings.Lock()

			for _, finding := range out.findings {
				run.collector.add(finding)
			}

			findings.Unlock()
			out.findings = nil
		}

		run.results[i] = out
	}

	run.distributeChecks(execute)

	run.fillCancelledChecks()
}

func (run *execution) distributeChecks(execute func(int)) {
	if run.engine.workers == 1 {
		for i := range run.checks {
			execute(i)
		}

		return
	}

	jobs := make(chan int, len(run.checks))
	for i := range run.checks {
		jobs <- i
	}

	close(jobs)

	var wg sync.WaitGroup
	for range min(run.engine.workers, len(run.checks)) {
		wg.Go(func() {
			for i := range jobs {
				execute(i)
			}
		})
	}

	wg.Wait()
}

func (run *execution) fillCancelledChecks() {
	// Only checks that never acquired a slot need synthetic cancelled coverage.
	// Executed checks already own their complete per-file result storage.
	for i := range run.results {
		out := &run.results[i]
		if out.fileChecks == nil && out.check.Status == report.OutcomeCancelled {
			out.fileChecks = make([]report.FileCheck, len(run.documents))
			for j := range out.fileChecks {
				out.fileChecks[j] = report.FileCheck{AnalyzerID: out.check.AnalyzerID, Status: report.OutcomeCancelled}
			}
		}
	}
}

// executeCheck owns the concurrency slot and the per-check operation budget.
func (run *execution) executeCheck(i int, done <-chan struct{}) (outcome, bool) {
	if run.options.Slots != nil {
		select {
		case run.options.Slots <- struct{}{}:
		case <-done:
			return outcome{}, false
		}
	}

	budget := run.options.Limits.MaxFindings
	if run.options.MatchLimit > 0 {
		budget = run.options.MatchLimit
	}

	task := run.ctx
	if run.options.MaxOperations > 0 {
		task = analysisbudget.WithLimit(run.ctx, run.options.MaxOperations/uint64(run.operationTasks)) //nolint:gosec // G115: OperationTasks counts this executing check plus nonnegative preparation tasks.
	}

	out := run.engine.runCheck(task, run.checks[i], run.engine.rules[i], run.documents, run.byPath, budget, run.ledger)
	if run.options.Slots != nil {
		<-run.options.Slots
	}

	return out, true
}
