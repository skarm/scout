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
	python          bundle.PythonEffects
	registrations   configuration.Registrations
	engine          *Engine
	ctx             context.Context
	snapshot        artifact.Snapshot
	options         RunOptions
	files           []artifact.File
	documents       []document.File
	graph           report.ComponentGraph
	hookSources     hooktrace.Sources
	expanded        extract.Result
	inputs          []report.File
	checks          []check.Analyzer
	ledger          *validation.Ledger
	results         []outcome
	collector       *findingCollector
	byPath          map[string]document.File
	fileIndex       map[string]int
	checkOperations uint64
	capturedCount   int
	analysis        report.Analysis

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

	expanded, extractionErr := extract.ExpandStatic(run.ctx, files, run.options.Extraction, run.options.Repository != nil)
	if extractionErr != nil && run.ctx.Err() == nil {
		return extractionErr
	}

	files = append(files, expanded.Files...)
	run.prepareGraph(files, expanded.Report)
	documents, graph := run.documents, run.graph

	sourceQuota := uint64(1 << 20)
	if run.options.MaxOperations > 0 {
		sourceQuota = run.options.MaxOperations / 64
		run.options.MaxOperations -= sourceQuota
	}

	documents, prepared := analyzer.Prepare(run.ctx, run.engine.analyzers, documents, run.options.candidateLimit(), run.options.MaxOperations)
	documents = harness.ApplyConfigScopes(documents, graph)

	if run.options.Environment != nil {
		*run.options.Environment = bundle.CollectSurface(run.ctx, documents, expanded.Report, environmentOperations, run.options.Environment.IncludeCapabilityDetails)
	}

	checks, checkOperations := prepared.Bind(run.ctx, documents, expanded.Report, graph, &run.python)

	run.registrations = configuration.SourceTools(run.ctx, documents, checks, sourceQuota, expanded.Report)

	inputs := make([]report.File, len(files))
	for i, f := range files {
		inputs[i] = f.Metadata()
	}

	var repository *report.Repository
	if run.options.Repository != nil {
		repository = run.options.Repository.Report
	}

	ledger := validation.NewStatic(inputs, run.engine.rules, graph, validation.MaxTasks, run.options.Semantic.Enabled, repository)

	results := make([]outcome, len(run.engine.analyzers))
	for i, rule := range run.engine.rules {
		results[i].check = report.Check{AnalyzerID: rule.ID, Version: rule.Version, Status: report.OutcomeCancelled}
	}

	collector := newFindingCollector(run.options.Limits.MaxFindings)
	run.files, run.documents, run.graph, run.expanded = files, documents, graph, expanded

	run.inputs, run.checks, run.ledger = inputs, checks, ledger
	run.results, run.collector, run.checkOperations, run.capturedCount = results, collector, checkOperations, capturedCount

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
		if out.fileStatuses == nil && out.check.Status == report.OutcomeCancelled {
			out.fileStatuses = make([]string, len(run.documents))
			for j := range out.fileStatuses {
				out.fileStatuses[j] = report.OutcomeCancelled
			}
		}
	}
}

func (o *RunOptions) candidateLimit() int {
	if o.MatchLimit > 0 {
		return o.MatchLimit
	}

	return o.Limits.MaxFindings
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

	task := run.ctx
	if run.options.MaxOperations > 0 {
		task = analysisbudget.WithLimit(run.ctx, run.checkOperations)
	}

	out := run.engine.runCheck(task, run.checks[i], run.engine.rules[i], run.documents, run.byPath, run.options.candidateLimit(), run.ledger)
	if run.options.Slots != nil {
		<-run.options.Slots
	}

	return out, true
}

// Native sessions have their own bounded pool. Only read prepared documents
// concurrently. Merge evidence after all checks, in the original ledger order.
func (run *execution) analyzeDocuments() {
	var wg sync.WaitGroup

	var out report.SignatureReport

	scan := func() {
		out = scanSignatures(run.ctx, run.documents, run.engine.signatures, run.options.SignatureRuntime)
	}

	parallel := run.engine.signatures.Enabled && run.options.SignatureRuntime != nil && run.engine.workers > 1
	if parallel {
		wg.Go(scan)
	}

	run.executeChecks()
	run.buildAnalysis()

	if parallel {
		wg.Wait()
	} else {
		scan()
	}

	run.analysis.Signatures = out
}
