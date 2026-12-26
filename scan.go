package scout

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/skarm/scout/fetch"
	"github.com/skarm/scout/internal/analysis/engine"
	"github.com/skarm/scout/internal/analysis/environment"
	"github.com/skarm/scout/internal/analysis/semantic"
	"github.com/skarm/scout/internal/analysis/skillworkflow"
	"github.com/skarm/scout/internal/analysis/update"
	"github.com/skarm/scout/internal/artifactpath"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/capture/external"
	"github.com/skarm/scout/internal/capture/ingest"
	"github.com/skarm/scout/internal/servicebudget"
	"github.com/skarm/scout/internal/syntax/filetype"
	"github.com/skarm/scout/osv"
	"github.com/skarm/scout/report"
	"github.com/skarm/scout/review"
)

// Scan inspects one target and returns a sealed run. ErrIncomplete preserves
// available observations; preflight failures may return no run.
func (s *Scanner) Scan(ctx context.Context, target Target) (report.Run, error) {
	return s.ScanMany(ctx, []Target{target})
}

// ScanMany scans targets concurrently and retains results in input order.
// Targets share aggregate budgets. ErrIncomplete preserves the available run
// and observations.
func (s *Scanner) ScanMany(ctx context.Context, targets []Target) (report.Run, error) {
	return s.execute(ctx, targets, report.ScanOperation, CompareOptions{})
}

// Compare rescans before and after under the same configuration and returns
// both analyses with a bounded delta. Both targets must be local paths.
func (s *Scanner) Compare(ctx context.Context, before, after Target, options CompareOptions) (report.Run, error) {
	if err := (report.UpdateOptions{MaxChanges: options.MaxChanges}).Validate(); err != nil {
		return report.Run{}, &Error{Code: "invalid_comparison_options", Cause: ErrInvalidInput}
	}

	if !before.IsLocal() || !after.IsLocal() {
		return report.Run{}, &Error{Code: "comparison_requires_local_inputs", Cause: ErrInvalidInput}
	}

	return s.execute(ctx, []Target{before, after}, report.CompareOperation, options)
}

func (s *Scanner) execute(ctx context.Context, targets []Target, operation report.Operation, comparison CompareOptions) (report.Run, error) {
	return s.executeWithin(ctx, targets, operation, comparison, false)
}

func (s *Scanner) executeWithin(ctx context.Context, targets []Target, operation report.Operation, comparison CompareOptions, joint bool) (report.Run, error) {
	if err := s.validateTargets(ctx, targets); err != nil {
		return report.Run{}, err
	}

	for _, target := range targets {
		if target.skillExclusions != nil && (len(targets) != 1 || operation != report.ScanOperation || joint || s.options.External != nil) {
			return report.Run{}, &Error{Code: "invalid_skill_exclusion_scope", Cause: errors.Join(ErrInvalidInput,
				errors.New("skill exclusions require a single scan without environment or external traversal"))}
		}
	}

	if err := s.validateRepositoryTargets(targets, operation, joint); err != nil {
		return report.Run{}, err
	}

	if err := s.admit(); err != nil {
		return report.Run{}, err
	}
	defer s.active.Done()

	call, cancel := context.WithTimeout(ctx, s.options.Limits.Timeout)
	defer cancel()

	var surfaces []environment.Surface
	if joint || comparison.IncludeCapabilities {
		surfaces = make([]environment.Surface, len(targets))
		for i := range surfaces {
			surfaces[i].IncludeCapabilityDetails = comparison.IncludeCapabilities
		}
	}

	run, outcomes := s.inspectTargets(call, targets, operation, surfaces)
	consolidateTargets(&run, outcomes, s.options.Limits.Retention.MaxFindings)
	targetErr := inspectionErrors(outcomes)

	if joint {
		const environmentBudgetDivisor = 8

		observations := environment.Build(call, surfaces, run.Targets, s.options.Limits.Retention.MaxFindings, s.options.Limits.Analysis.MaxOperations/environmentBudgetDivisor)

		run.Environment = &observations
		if observations.Completeness != report.Complete {
			if run.State != report.RunCancelled {
				run.State = report.RunIncomplete
			}

			run.Problems = append(run.Problems, report.Problem{Code: "environment_incomplete", Phase: "environment", Message: "Selected environment relationships were not completely inspected."})
			targetErr = errors.Join(targetErr, ErrIncomplete)
		}
	}

	if operation == report.CompareOperation {
		targetErr = errors.Join(targetErr, buildComparison(call, &run, comparison, surfaces))
	}

	baseline, err := sealExecution(call, run, targetErr)

	return addSkillWorkflows(call, baseline, outcomes), err
}

// Validation is complete before admission or any caller-owned reader is read.
func (s *Scanner) validateTargets(ctx context.Context, targets []Target) error {
	if s == nil {
		return ErrClosed
	}

	if ctx == nil || len(targets) == 0 || len(targets) > MaxScanTargets {
		return &Error{Code: "invalid_request", Cause: ErrInvalidInput}
	}

	for _, target := range targets {
		if err := target.validate(); err != nil {
			return &Error{Code: "invalid_target", Cause: errors.Join(ErrInvalidInput, err)}
		}

		if target.kind == readerTarget {
			if err := artifactpath.Validate(target.name, s.options.Limits.Capture.MaxPathBytes, s.options.Limits.Capture.MaxDepth); err != nil {
				return &Error{Code: "invalid_reader_name", Cause: errors.Join(ErrInvalidInput, err)}
			}
		}
	}

	return nil
}

// Workers own disjoint result positions; completion order cannot reorder them.
// One slot pool bounds analyzer execution across every target in this run.
type targetOutcome struct {
	problem   string
	err       error
	workflows *skillworkflow.Batch
}

func inspectionErrors(outcomes []targetOutcome) error {
	var failures [MaxScanTargets]error

	n := 0

	for _, outcome := range outcomes {
		if outcome.err != nil {
			failures[n] = outcome.err
			n++
		}
	}

	return errors.Join(failures[:n]...)
}

func (s *Scanner) inspectTargets(ctx context.Context, targets []Target, operation report.Operation, surfaces []environment.Surface) (report.Run, []targetOutcome) {
	run := report.Run{
		Operation: operation,
		State:     report.RunComplete,
		Engine:    s.identity,
		Plan:      s.InspectionPlan(),
		Targets:   make([]report.TargetResult, len(targets)),
		Problems:  []report.Problem{},
	}
	run.Plan.Repository = targets[0].repositoryPlan()
	run.Plan.Limits.MaxServiceRequests = servicebudget.Requests(ctx, run.Plan.Limits.MaxServiceRequests)
	outcomes := make([]targetOutcome, len(targets))
	slots := make(chan struct{}, s.options.Concurrency.Workers)

	jobs := make(chan int, len(targets))
	for i := range targets {
		jobs <- i
	}

	close(jobs)

	var workers sync.WaitGroup
	for w := 0; w < min(len(targets), s.options.Concurrency.Targets); w++ {
		workers.Go(func() {
			for i := range jobs {
				options := s.targetOptions(ctx, i, len(targets), operation)

				var surface *environment.Surface
				if surfaces != nil {
					surface = &surfaces[i]
					options.Limits.Analysis.MaxOperations -= (options.Limits.Analysis.MaxOperations + 7) / 8
				}

				result, outcome := s.scanTarget(ctx, targets[i], i, options, slots, surface)
				if operation == report.CompareOperation {
					if i == 0 {
						result.Role = report.TargetRoleBefore
					} else {
						result.Role = report.TargetRoleAfter
					}
				}

				run.Targets[i], outcomes[i] = result, outcome
			}
		})
	}

	workers.Wait()

	return run, outcomes
}

func (s *Scanner) targetOptions(ctx context.Context, index, count int, operation report.Operation) targetSettings {
	// New owns the option payloads, so each target can share the read-only
	// rules, offline cache and certificate pools. Copy adjustable options below.
	o := s.options

	if operation == report.CompareOperation {
		index = count - 1
	} // both sides receive the same conservative quota

	quota := targetQuota{index: index, count: count}
	quota.applyLimits(&o.Limits)
	o.Limits.MaxServiceRequests = servicebudget.Requests(ctx, o.Limits.MaxServiceRequests)

	if o.External != nil {
		external := *o.External
		external.MaxRequests = int(quota.allocate(int64(external.MaxRequests)))
		external.MaxBytes = quota.allocate(external.MaxBytes)
		o.External = &external
	}

	if o.Vulnerabilities != nil {
		vulnerabilities := *o.Vulnerabilities
		o.Vulnerabilities = &vulnerabilities
	}

	settings := targetSettings{Options: o}
	settings.allocateServices(quota)

	return settings
}

func (s *Scanner) scanTarget(ctx context.Context, target Target, index int, options targetSettings, slots chan struct{}, surface *environment.Surface) (report.TargetResult, targetOutcome) {
	result := report.TargetResult{
		ID:    fmt.Sprintf("target-%d", index),
		Index: index,
		Label: target.name,
		State: report.RunFailed,
	}
	if err := ctx.Err(); err != nil {
		result.State = report.RunCancelled
		return result, targetOutcome{err: err}
	}

	if problem := options.budgetProblem(); problem != "" {
		result.State = report.RunIncomplete
		return result, targetOutcome{err: ErrIncomplete, problem: problem}
	}

	var (
		snapshot   artifact.Snapshot
		source     *fetch.Provenance
		captureErr error
		repo       *engine.RepositoryPreparation
	)
	if target.repository != nil {
		repo = s.engine.PrepareRepository(ctx, target.repository.Scope)
		snapshot, captureErr = ingest.ReadRepository(ctx, target.name, options.captureLimits(), repo.Report, repo.Select)
	} else {
		snapshot, source, captureErr = capture(ctx, target, options.Options)
	}

	var closure *report.ExternalClosure

	if captureErr == nil && options.External != nil {
		if options.External.MaxRequests < 1 || options.External.MaxBytes < 1 {
			captureErr = errors.New("external traversal quota exhausted")
		} else {
			var externalErr error

			snapshot, closure, externalErr = external.Expand(ctx, snapshot, options.External.internal(), *options.Download, options.captureLimits())
			captureErr = errors.Join(captureErr, externalErr)
		}
	}

	engineOptions := s.engineOptions(options, slots)
	engineOptions.Environment = surface
	engineOptions.Repository = repo
	collectWorkflows := target.kind != remoteTarget && closure == nil && ctx.Value(withoutSkillWorkflowsKey{}) == nil
	analysis, workflows, runErr := s.engine.RunWithWorkflows(ctx, snapshot, engineOptions, collectWorkflows)

	analysis.External = closure
	if closure != nil {
		analysis.Limitations = append(analysis.Limitations, "External traversal covers bounded literal absolute source URLs on operator-approved origins. Dynamic URLs, package-manager resolution and references hidden in opaque containers are not a complete installation closure.")
	}

	s.describeAnalysis(&analysis, source, captureErr)

	analysis.Inspection.Limits.Capture = options.captureLimits()
	analysis.Inspection.Limits.Extraction = options.Limits.Extraction
	analysis.Inspection.Limits.MaxOperations = options.Limits.Analysis.MaxOperations
	analysis.Inspection.Limits.MaxServiceRequests = options.Limits.MaxServiceRequests

	if repo != nil {
		analysis.Inspection.Repository = target.repositoryPlan()
	}

	if target.skillExclusions != nil {
		analysis.Artifact.ExcludeGlobs = target.skillExclusions.Patterns()
		count := 0

		for _, file := range analysis.Artifact.Files {
			if file.Reason == report.CaptureOperatorExcluded {
				count++
			}
		}

		analysis.Diagnostics = append(analysis.Diagnostics, report.Diagnostic{
			Code: "skill_exclusion_patterns", Message: fmt.Sprintf("Excluded files: %d. Operator globs: %q.", count, analysis.Artifact.ExcludeGlobs),
		})
	}

	result.Analysis = analysis
	result.State = targetState(ctx.Err(), captureErr, analysis.Coverage.Completeness)

	return result, targetOutcome{err: errors.Join(captureErr, runErr), workflows: workflows}
}

func (s *Scanner) engineOptions(options targetSettings, slots chan struct{}) engine.RunOptions {
	settings := engine.RunOptions{
		SnapshotAsOf:       options.SnapshotAsOf,
		Engine:             s.identity,
		Profile:            string(options.Profile),
		Limits:             options.captureLimits(),
		Extraction:         options.Limits.Extraction,
		Harness:            options.Harness,
		Vulnerabilities:    osv.DefaultOptions(),
		Semantic:           review.DefaultOptions(),
		SignatureRuntime:   s.signatures,
		Slots:              slots,
		MaxOperations:      options.Limits.Analysis.MaxOperations,
		MatchLimit:         options.Limits.Analysis.MaxMatchesPerRule,
		SemanticQuota:      options.semanticQuota,
		VulnerabilityQuota: options.vulnerabilityQuota,
	}

	if options.Vulnerabilities != nil {
		settings.Vulnerabilities = *options.Vulnerabilities
	}

	if options.Review != nil {
		settings.Semantic = options.Review.Settings
		settings.Provider = options.Review.Provider
	}

	return settings
}

func (s *Scanner) describeAnalysis(analysis *report.Analysis, source *fetch.Provenance, captureErr error) {
	analysis.Source = source

	analysis.Inspection = s.InspectionPlan()
	if a := analysis.Coverage.Assessment; a != nil {
		for _, c := range analysis.Inspection.Checks {
			if !c.Selected {
				a.Disabled = append(a.Disabled, c.ID)
			}
		}
	}

	analysis.SummarizeEvidence()
	analysis.SchemaVersion = report.AnalysisSchema
	analysis.EngineVersion = s.identity.Version
	analysis.RulepackDigest = s.identity.RulepackDigest
	analysis.Profile = s.plan.Name

	if captureErr != nil {
		analysis.Coverage.Completeness = report.Failed
		analysis.Diagnostics = append(analysis.Diagnostics, report.Diagnostic{
			Code:         "ingest_failed",
			Message:      "Input capture failed; any obtained evidence is retained.",
			AffectsScope: true,
		})
	}
}

// Shared retention can make a formerly complete target incomplete. Collect
// target problems only after that reduction, retaining every sibling result.
func consolidateTargets(run *report.Run, outcomes []targetOutcome, findingsLimit int) {
	retainRunFindings(run, findingsLimit)

	for i, target := range run.Targets {
		if target.State != report.RunComplete {
			switch {
			case target.State == report.RunCancelled:
				run.State = report.RunCancelled
			case run.State != report.RunCancelled:
				run.State = report.RunIncomplete
			}

			code := outcomes[i].problem
			if code == "" {
				code = problemCode(target.State)
			}

			run.Problems = append(run.Problems, report.Problem{
				Code:     code,
				Phase:    "scan",
				TargetID: target.ID,
				Message:  "Target inspection did not complete.",
			})

			if outcomes[i].err == nil {
				outcomes[i].err = ErrIncomplete
			}
		}
	}
}

func buildComparison(ctx context.Context, run *report.Run, options CompareOptions, surfaces []environment.Surface) error {
	changes, err := update.BuildWithSurfaces(ctx, run.Targets[0].Analysis, run.Targets[1].Analysis, report.UpdateOptions{MaxChanges: options.MaxChanges}, surfaces)

	run.Comparison = &changes
	if err != nil || changes.Completeness != report.Complete {
		switch {
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			run.State = report.RunCancelled
		case run.State != report.RunCancelled:
			run.State = report.RunIncomplete
		}

		run.Problems = append(run.Problems, report.Problem{
			Code:    "comparison_incomplete",
			Phase:   "compare",
			Message: "Comparison did not complete.",
		})

		return errors.Join(ErrIncomplete, err)
	}

	return nil
}

func sealExecution(ctx context.Context, run report.Run, targetErr error) (report.Run, error) {
	sealed, err := report.SealRun(run)
	if err != nil {
		return run, &Error{Code: "invalid_execution_result", Cause: errors.Join(ErrIncomplete, err)}
	}
	// Observe cancellation once after finalization. State and returned error use
	// the same observation; a deadline expiring during hashing cannot become an
	// apparently complete, policy-allowing run with a context error beside it.
	contextErr := ctx.Err()
	if contextErr != nil && sealed.State != report.RunCancelled {
		run.State = report.RunCancelled
		run.Problems = append(run.Problems, report.Problem{
			Code:    "cancelled",
			Phase:   "finalize",
			Message: "Execution was cancelled during finalization.",
		})

		sealed, err = report.SealRun(run)
		if err != nil {
			return run, &Error{Code: "invalid_execution_result", Cause: errors.Join(ErrIncomplete, contextErr, err)}
		}
	}

	combined := errors.Join(targetErr, contextErr)
	if sealed.State != report.RunComplete {
		combined = errors.Join(ErrIncomplete, combined)
	}

	return sealed, combined
}

func problemCode(state report.State) string {
	switch state {
	case report.RunCancelled:
		return "cancelled"
	case report.RunFailed:
		return "capture_failed"
	default:
		return "inspection_incomplete"
	}
}

type targetQuota struct{ index, count int }

func (q targetQuota) allocate(total int64) int64 {
	share := total / int64(q.count)
	if int64(q.index) < total%int64(q.count) {
		share++
	}

	return share
}

func (q targetQuota) applyLimits(limits *Limits) {
	c := &limits.Capture
	c.MaxTotalBytes = min(c.MaxTotalBytes, q.allocate(limits.MaxCaptureBytes))
	c.MaxFileBytes = min(c.MaxFileBytes, c.MaxTotalBytes)
	c.MaxArchiveBytes = min(c.MaxArchiveBytes, c.MaxTotalBytes)
	c.MaxFiles = min(c.MaxFiles, int(q.allocate(int64(limits.MaxCaptureFiles))))
	c.MaxEntries = min(c.MaxEntries, int(q.allocate(int64(limits.MaxCaptureEntries))))
	e := &limits.Extraction
	e.MaxTotalBytes = min(e.MaxTotalBytes, q.allocate(limits.MaxExtractedBytes))
	e.MaxObjectBytes = min(e.MaxObjectBytes, e.MaxTotalBytes)
	//nolint:gosec // G115: Options.Validate bounds MaxOperations to 1..1<<40 before allocating target quotas.
	limits.Analysis.MaxOperations = uint64(q.allocate(int64(limits.Analysis.MaxOperations)))
}

type targetSettings struct {
	Options
	semanticQuota      *semantic.Quota
	vulnerabilityQuota *int
}

func (o *targetSettings) allocateServices(quota targetQuota) {
	requests := int(quota.allocate(int64(o.Limits.MaxServiceRequests)))

	services := 0
	if o.Review != nil {
		services++
	}

	advisoryNetwork := o.Vulnerabilities != nil && o.Vulnerabilities.AllowNetwork
	if advisoryNetwork {
		services++
	}

	if o.External != nil {
		services++
	}

	requests /= max(1, services)
	if o.External != nil {
		o.External.MaxRequests = min(o.External.MaxRequests, requests)
	}

	if o.Review != nil {
		o.semanticQuota = &semantic.Quota{
			Requests:   min(o.Review.Settings.MaxRequests, requests),
			InputBytes: int(quota.allocate(int64(o.Review.Settings.MaxInputBytes))),
		}
	}

	if advisoryNetwork {
		v := min(o.Vulnerabilities.MaxRequests, requests)
		o.vulnerabilityQuota = &v
	}
}

func (o *targetSettings) budgetProblem() string {
	switch {
	case o.Limits.Capture.MaxFiles <= 0 || o.Limits.Capture.MaxTotalBytes <= 0 || o.Limits.Capture.MaxEntries <= 0:
		return "capture_budget_exceeded"
	case o.Limits.Extraction.MaxTotalBytes <= 0:
		return "extraction_budget_exceeded"
	case o.Limits.Analysis.MaxOperations == 0:
		return "analysis_budget_exceeded"
	default:
		return ""
	}
}

func targetState(contextErr, captureErr error, completeness report.Completeness) report.State {
	switch {
	case contextErr != nil:
		return report.RunCancelled
	case captureErr != nil || completeness == report.Failed:
		return report.RunFailed
	case completeness != report.Complete:
		return report.RunIncomplete
	default:
		return report.RunComplete
	}
}

func capture(ctx context.Context, target Target, options Options) (artifact.Snapshot, *fetch.Provenance, error) {
	switch target.kind {
	case pathTarget:
		if target.skillExclusions != nil {
			snapshot, err := ingest.ReadSkill(ctx, target.name, options.captureLimits(), *target.skillExclusions)
			return snapshot, nil, err
		}

		snapshot, err := ingest.Read(ctx, target.name, options.captureLimits())

		return snapshot, nil, err
	case readerTarget:
		return captureReader(ctx, target, options.Limits.Capture)
	case remoteTarget:
		return captureRemote(ctx, target, options)
	default:
		return artifact.Snapshot{}, nil, ErrInvalidInput
	}
}

func captureReader(ctx context.Context, target Target, c CaptureLimits) (artifact.Snapshot, *fetch.Provenance, error) {
	if err := artifactpath.Validate(target.name, c.MaxPathBytes, c.MaxDepth); err != nil {
		return artifact.Snapshot{}, nil, err
	}

	limit := min(c.MaxTotalBytes, max(c.MaxFileBytes, c.MaxArchiveBytes))

	data, readErr := io.ReadAll(io.LimitReader(captureInput{ctx: ctx, input: target.input}, limit+1))

	if int64(len(data)) > limit {
		return artifact.Snapshot{}, nil, errors.New("input byte budget exceeded")
	}

	allowed := c.MaxFileBytes
	if filetype.Inspect(target.name, string(data), false).Category == "archive" {
		allowed = c.MaxArchiveBytes
	}

	if int64(len(data)) > allowed {
		return artifact.Snapshot{}, nil, errors.New("input file budget exceeded")
	}

	return artifact.New("memory", []artifact.File{artifact.NewFile(target.name, data, false)}, nil, nil, readErr == nil), nil, readErr
}

type captureInput struct {
	ctx   context.Context
	input ContextReader
}

func (r captureInput) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}

	n, err := r.readContext(p)
	if n < 0 || n > len(p) {
		n, err = 0, errors.New("input reader returned an invalid byte count")
	}

	if stopped := r.ctx.Err(); stopped != nil {
		return n, stopped
	}

	return n, err
}

// Only the caller's callback runs under recovery. A panic here would otherwise
// escape the target worker and could not be recovered by the caller of Scan.
func (r captureInput) readContext(p []byte) (n int, err error) {
	defer func() {
		if recover() != nil {
			n, err = 0, errors.New("input reader panicked")
		}
	}()

	return r.input.ReadContext(r.ctx, p)
}

func captureRemote(ctx context.Context, target Target, options Options) (artifact.Snapshot, *fetch.Provenance, error) {
	if options.Download == nil || !options.Download.Enabled {
		return artifact.Snapshot{}, nil, errors.New("download permission required")
	}

	download := *options.Download
	if target.pin.Revision != "" {
		download.Revision = target.pin.Revision
	}

	if target.pin.SHA256 != "" {
		download.ExpectedSHA256 = target.pin.SHA256
	}

	if download.Revision == "" && download.ExpectedSHA256 == "" && fetch.IsGitCloneURL(target.name) {
		download.Git = true
	}

	limits := options.captureLimits()

	download.MaxBytes = min(download.MaxBytes, limits.MaxTotalBytes)
	if fileLimit := max(limits.MaxFileBytes, limits.MaxArchiveBytes); download.MaxBytes > fileLimit {
		// Git trees contain multiple top-level files. Get handles target errors.
		resolved, _ := fetch.ResolveTarget(target.name, download)
		if resolved.Kind != fetch.KindGitTree {
			download.MaxBytes = fileLimit
		}
	}

	payload, err := fetch.Get(ctx, target.name, download)
	if err != nil {
		return artifact.Snapshot{}, &payload.Source, err
	}

	if payload.Source.Kind == fetch.KindGitTree {
		snapshot, err := ingest.ReadGitTree(ctx, payload.Data, limits)
		if err != nil {
			payload.Source.Status = "rejected_git_tree"
		}

		return snapshot, &payload.Source, err
	}

	if err := artifactpath.Validate(payload.Name, options.Limits.Capture.MaxPathBytes, options.Limits.Capture.MaxDepth); err != nil {
		payload.Source.Status = "rejected_path"
		return artifact.Snapshot{}, &payload.Source, err
	}

	allowed := options.Limits.Capture.MaxFileBytes
	if filetype.Inspect(payload.Name, string(payload.Data), false).Category == "archive" {
		allowed = options.Limits.Capture.MaxArchiveBytes
	}

	if int64(len(payload.Data)) > allowed {
		payload.Source.Status = "rejected_file_budget"
		return artifact.Snapshot{}, &payload.Source, errors.New("remote file budget exceeded")
	}

	return artifact.New("remote", []artifact.File{artifact.NewFile(payload.Name, payload.Data, false)}, nil, nil, true), &payload.Source, nil
}
