package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/skarm/scout"
	"github.com/skarm/scout/baseline"
	"github.com/skarm/scout/fetch"
	"github.com/skarm/scout/internal/repostate"
	"github.com/skarm/scout/internal/signatures"
	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"
	"github.com/skarm/scout/rulepack"
)

const (
	maxOfflineCacheFileBytes = 8 << 20
)

func scanCommand(ctx context.Context, r request, stdin io.Reader, stdout, stderr io.Writer) int {
	if r.showConfig && len(r.targets) == 0 {
		return displayConfig(ctx, r, stdout, stderr)
	}

	targets, err := r.scanTargets(stdin)
	if err != nil {
		return usageError(stderr, err.Error())
	}

	return executeRequest(ctx, r, targets, report.ScanOperation, stdout, stderr)
}

func compareCommand(ctx context.Context, r request, stdout, stderr io.Writer) int {
	if r.showConfig && len(r.targets) == 0 {
		return displayConfig(ctx, r, stdout, stderr)
	}

	if err := r.validateComparison(); err != nil {
		return usageError(stderr, err.Error())
	}

	return executeRequest(ctx, r, []scout.Target{scout.Path(r.targets[0]), scout.Path(r.targets[1])}, report.CompareOperation, stdout, stderr)
}

func requestError(err error, stderr io.Writer) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}

	return usageError(stderr, err.Error())
}

func (r *request) scanTargets(stdin io.Reader) ([]scout.Target, error) {
	if len(r.skillExcludes) != 0 {
		if len(r.targets) != 1 || fetch.IsRemote(r.targets[0]) {
			return nil, errors.New("--exclude requires one local skill directory without stdin, environment or external traversal")
		}

		target, err := scout.SkillPath(r.targets[0], r.skillExcludes...)
		if err != nil {
			return nil, err
		}

		return []scout.Target{target}, nil
	}

	if r.stdinName != "" {
		if len(r.targets) != 0 {
			return nil, errors.New("--stdin requires a single named input without positional targets")
		}

		return []scout.Target{stdinReaderTarget(r.stdinName, stdin)}, nil
	}

	if len(r.targets) == 0 || len(r.targets) > scout.MaxScanTargets {
		return nil, errors.New("scan requires 1..32 targets")
	}

	targets := make([]scout.Target, len(r.targets))
	for i, name := range r.targets {
		target, err := r.scanTarget(name)
		if err != nil {
			return nil, err
		}

		targets[i] = target
		if r.environment && !target.IsLocal() {
			return nil, errors.New("environment analysis requires local paths")
		}
	}

	return targets, nil
}

func (r *request) localInputs() []string {
	var inputs []string

	for _, name := range r.targets {
		if !fetch.IsRemote(name) {
			inputs = append(inputs, name)
		}
	}

	return inputs
}

const (
	reportPublicationTimeout = 10 * time.Second
)

func (r *request) loadTrusted(ctx context.Context) error {
	inputs := r.localInputs()
	// Recheck the config boundary after all targets have been parsed.
	if r.configPath != "" {
		if _, err := readTrusted(r.configPath, inputs, maxConfigBytes); err != nil {
			return errors.New("config must be outside every input")
		}
	}

	if err := r.loadBaseline(inputs); err != nil {
		return err
	}

	if err := r.loadTrustedServices(inputs); err != nil {
		return err
	}

	return r.loadTrustedSnapshot(ctx, inputs)
}

func (r *request) loadBaseline(inputs []string) error {
	if r.settings.BaselinePath == "" {
		return nil
	}

	d, err := loadOperatorBaseline(r.settings.BaselinePath, inputs)
	if err != nil {
		return err
	}

	r.settings.Policy.Approvals = d

	return nil
}

func loadOperatorBaseline(path string, inputs []string) (*baseline.Document, error) {
	if path == "" {
		return nil, nil
	}

	data, err := readTrusted(path, inputs, baseline.MaxBytes)
	if err != nil {
		return nil, errors.New("cannot read operator baseline")
	}

	d, err := baseline.Parse(data)
	if err != nil {
		return nil, err
	}

	return &d, nil
}

func (r *request) loadTrustedServices(inputs []string) error {
	if r.settings.RulepackPath != "" {
		data, err := readTrusted(r.settings.RulepackPath, inputs, rulepack.MaxBytes)
		if err != nil {
			return errors.New("cannot read rulepack artifact")
		}

		r.settings.Scanner.Signatures.Rulepack = data
	}

	if r.settings.ExtraRulesPath != "" {
		data, err := readTrusted(r.settings.ExtraRulesPath, inputs, signatures.MaxExtraRuleBytes)
		if err != nil {
			return errors.New("cannot read extra rules")
		}

		r.settings.Scanner.Signatures.ExtraRules = data
	}

	if r.settings.OSVCachePath != "" {
		data, err := readTrusted(r.settings.OSVCachePath, inputs, maxOfflineCacheFileBytes)
		if err != nil {
			return errors.New("cannot read vulnerability cache")
		}

		if r.settings.Scanner.Vulnerabilities == nil {
			return errors.New("cache requires vulnerability service")
		}

		r.settings.Scanner.Vulnerabilities.Offline = data
	}

	return nil
}

func (r *request) publishRun(ctx context.Context, outputs []destination, operation report.Operation, run report.Run, gate *policy.Gate, stdout, stderr io.Writer) int {
	if run.Digest == "" {
		r.publishProblem(ctx, outputs, operation, report.Problem{Code: "execution_failed", Phase: "execute"}, stdout, stderr)
		return 2
	}

	d, recordErr := r.evaluateRecord(ctx, run, gate)
	if recordErr != nil {
		if d.Run.Digest == "" {
			return usageError(stderr, recordErr.Error())
		}

		_, _ = fmt.Fprintln(stderr, recordErr)
	}

	prepared, err := report.Prepare(d)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "report preparation failed:", err)
		return 2
	}
	// A cancelled scan still publishes its partial evidence under a separate,
	// bounded publication context. It does not resume analysis or service calls.
	publish, cancel := context.WithTimeout(context.WithoutCancel(ctx), reportPublicationTimeout)
	defer cancel()

	if r.repo.approve {
		if err = r.approveRecord(ctx, repostate.Candidate(d), stdout); err != nil {
			return usageError(stderr, err.Error())
		}

		return 0
	}

	if err = r.publish(publish, outputs, prepared, stdout); err != nil {
		_, _ = fmt.Fprintln(stderr, "report publication failed:", err)
		return 2
	}

	if recordErr != nil {
		return 2
	}

	if err = r.saveRecords(publish, d); err != nil {
		return usageError(stderr, err.Error())
	}

	return policy.PreparedCode(prepared)
}

func (r *request) publishProblem(ctx context.Context, outputs []destination, operation report.Operation, problem report.Problem, stdout, stderr io.Writer) {
	publish, cancel := context.WithTimeout(context.WithoutCancel(ctx), reportPublicationTimeout)
	defer cancel()

	if err := r.publishFailure(publish, outputs, operation, problem, stdout); err != nil {
		_, _ = fmt.Fprintln(stderr, "report publication failed:", err)
	}
}

func (r *request) scanTarget(name string) (scout.Target, error) {
	if !fetch.IsRemote(name) {
		return scout.Path(name), nil
	}

	pin := r.settings.RemotePins[name]
	if r.revision != "" {
		pin.Revision = r.revision
	}

	if r.sha256 != "" {
		pin.SHA256 = r.sha256
	}

	return scout.Remote(name, pin)
}

func (r *request) validateComparison() error {
	if len(r.targets) != 2 {
		return errors.New("compare requires two local inputs")
	}

	if err := (report.UpdateOptions{MaxChanges: r.compare.MaxChanges}).Validate(); err != nil {
		return err
	}

	if slices.ContainsFunc(r.targets, fetch.IsRemote) {
		return errors.New("comparison inputs must be local")
	}

	return nil
}

func executeRequest(ctx context.Context, r request, targets []scout.Target, operation report.Operation, stdout, stderr io.Writer) int {
	if r.showConfig {
		return displayConfig(ctx, r, stdout, stderr)
	}

	if err := r.loadTrusted(ctx); err != nil {
		return usageError(stderr, err.Error())
	}

	outputs, err := r.outputs(true)
	if err != nil {
		return usageError(stderr, err.Error())
	}

	if r.repo.scope != "" {
		if err = r.prepareRecord(outputs); err != nil {
			return usageError(stderr, err.Error())
		}
	}

	gate, err := policy.New(r.settings.Policy)
	if err != nil {
		return usageError(stderr, err.Error())
	}

	scanner, err := scout.New(ctx, r.settings.Scanner)
	if err != nil {
		if errors.Is(err, scout.ErrInvalidOptions) {
			return usageError(stderr, err.Error())
		}

		_, _ = fmt.Fprintln(stderr, "scanner initialization failed:", err)
		r.publishProblem(ctx, outputs, operation, report.Problem{Code: "initialization_failed", Phase: "initialize"}, stdout, stderr)

		return 2
	}
	// Scanner.Close currently releases owned resources without returning errors.
	defer func() { _ = scanner.Close() }()

	var run report.Run
	if operation == report.CompareOperation {
		run, err = scanner.Compare(ctx, targets[0], targets[1], r.compare)
	} else if r.environment {
		run, err = scanner.ScanEnvironment(ctx, targets)
	} else {
		run, err = scanner.ScanMany(ctx, targets)
	}

	writeInspectionFailure(stderr, err, run.Digest != "")

	return r.publishRun(ctx, outputs, operation, run, gate, stdout, stderr)
}

func writeInspectionFailure(stderr io.Writer, err error, statusInReport bool) {
	if err == nil {
		return
	}

	if !statusInReport && errors.Is(err, scout.ErrIncomplete) {
		_, _ = fmt.Fprintln(stderr, scout.ErrIncomplete)
	}

	// Joined scan errors can contain multiple copies of the status sentinel.
	for line := range strings.SplitSeq(err.Error(), "\n") {
		if line != scout.ErrIncomplete.Error() {
			_, _ = fmt.Fprintln(stderr, line)
		}
	}
}
