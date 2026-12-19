package cli

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"time"

	"github.com/skarm/scout"
	"github.com/skarm/scout/internal/capture/artifact"
	configfile "github.com/skarm/scout/internal/commands/config"
	"github.com/skarm/scout/internal/commands/output"
	"github.com/skarm/scout/internal/distribution/attestation"
	"github.com/skarm/scout/internal/distribution/repopack"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"
)

func (p argvPatch) resolveRepository() (request, error) {
	r := p.values
	data := []byte(`{}`)

	if r.configPath != "" {
		var err error

		data, err = readTrusted(r.configPath, r.targets, maxConfigBytes)
		if err != nil {
			return r, errors.New("configuration must be outside every target")
		}
	}

	settings, err := configfile.Parse(data, r.grants)
	if err != nil {
		return r, err
	}

	if settings.BaselinePath != "" || settings.Policy.AllowGlobs || settings.Reviewer != nil || settings.Scanner.Vulnerabilities != nil || settings.Scanner.Download != nil || len(settings.RemotePins) != 0 {
		return r, errors.New("repository configuration cannot select baseline approvals, remote inputs or services")
	}

	return p.resolve(settings, os.LookupEnv)
}

const (
	flagPack          = "pack"
	flagPackKey       = "pack-key"
	flagPackStore     = "pack-store"
	flagPackVersion   = "pack-version"
	flagPackSHA256    = "pack-sha256"
	flagPackPublisher = "pack-publisher"
)

type packSelection struct {
	file, key, store, keyHash string
	pin                       repopack.Pin
	verified                  repopack.Pack
}

func (p *packSelection) bind(fs *flag.FlagSet) {
	fs.StringVar(&p.store, flagPackStore, "", "private operator package store")

	switch fs.Name() {
	case "pack inspect", "pack audit", "pack rollback", "pack update":
	default:
		fs.StringVar(&p.file, flagPack, "", "offline signed repository policy package")
	}

	fs.StringVar(&p.key, flagPackKey, "", "trusted publisher PEM key")
	fs.StringVar(&p.pin.Publisher, flagPackPublisher, "", "expected publisher")
	fs.IntVar(&p.pin.Version, flagPackVersion, 0, "expected positive version")
	fs.StringVar(&p.pin.SHA256, flagPackSHA256, "", "expected payload SHA-256")
}

type loadedPack struct {
	data   []byte
	events []activationEvent
}

func (p *packSelection) load(ctx context.Context, inputs []string) (loadedPack, error) {
	key, err := readTrusted(p.key, inputs, attestation.MaxTrustedKeyBytes)
	if err != nil {
		return loadedPack{}, errors.New("cannot read operator package key")
	}

	p.keyHash = artifact.Hash(key)

	var loaded loadedPack

	if p.store != "" {
		s, readErr := readPackStore(p.store, inputs)
		if readErr != nil {
			return loadedPack{}, readErr
		}

		loaded.events = s.Events
		loaded.data, err = p.selected(s.Current)
	} else {
		loaded.data, err = readTrusted(p.file, inputs, repopack.MaxBytes)
	}

	if err != nil {
		return loadedPack{}, errors.New("cannot read operator package")
	}

	p.verified, err = repopack.Verify(ctx, loaded.data, key, p.pin, time.Now())

	return loaded, err
}

func (r *request) configurePack(ctx context.Context) error {
	p := &r.repo.bundle
	if p.file == "" && p.store == "" && p.key == "" && p.pin == (repopack.Pin{}) {
		return nil
	}

	if _, err := p.load(ctx, r.targets); err != nil {
		return err
	}

	r.publicationInputs = append(r.publicationInputs, p.sourcePath(), p.key)
	v := p.verified

	settings := &r.settings
	if v.RequireFull && r.repo.scope != report.RepositoryScopeFull || v.RequireStandard && settings.Scanner.Profile != scout.Standard || p.conflictsWithScope(settings.Policy.Scope, r.repo.activationOnly) || v.MaxCaptureBytes > 0 && settings.Scanner.Limits.MaxCaptureBytes > v.MaxCaptureBytes {
		return errors.New("request conflicts with signed repository policy")
	}

	settings.Policy.RepositoryPack = p.pin.SHA256
	settings.Policy.BlockRepositoryMatches = v.BlockMatches
	settings.Policy.ReviewBelowThreshold = settings.Policy.ReviewBelowThreshold || v.ReviewBelowThreshold

	return nil
}

func (p *packSelection) conflictsWithScope(scope policy.ScopePolicy, activationOnly bool) bool {
	return p.verified.RequireConservative && (scope == policy.SelectedScope || activationOnly)
}

func (p *packSelection) sourcePath() string {
	if p.store != "" {
		return p.store
	}

	return p.file
}

func (p *packSelection) apply(run *report.Run) error {
	if err := p.verified.CheckPlan(run.Plan); err != nil {
		return err
	}

	planCopy := *run.Plan.Repository
	run.Plan.Repository = &planCopy
	run.Plan.Repository.Publisher = p.pin.Publisher
	run.Plan.Repository.PackVersion = p.pin.Version
	run.Plan.Repository.KeySHA256 = p.keyHash
	run.Plan.Repository.Pack = p.pin.SHA256

	run.Plan.Repository.PackExpires = p.verified.Deadline()
	for i := range run.Targets {
		a := &run.Targets[i].Analysis
		if a.Repository == nil {
			continue
		}

		plan := *run.Plan.Repository
		a.Inspection.Repository = &plan
		a.Repository.Matches = nil
		p.verified.Match(a)
	}

	return nil
}

func repositoryPackCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pack "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)

	var p packSelection
	p.bind(fs)

	var dest string
	if args[0] == "import" {
		fs.StringVar(&dest, flagOutput, "", "new versioned package file")
	}

	if err := parseFlags(fs, args[1:]); err != nil {
		return requestError(err, stderr)
	}

	if args[0] == "inspect" && fs.NArg() == 1 {
		if p.store != "" {
			return usageError(stderr, "choose a package file or --pack-store")
		}

		p.file = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return usageError(stderr, "unexpected positional argument")
	}

	loaded, err := p.load(ctx, nil)
	if err != nil {
		return usageError(stderr, err.Error())
	}

	if args[0] == "import" {
		if err = writeNewRepositoryFile(ctx, dest, []string{p.sourcePath(), p.key}, loaded.data); err != nil {
			return usageError(stderr, err.Error())
		}
	}

	if writeStructured(stdout, "json", p.verified) != nil {
		return 2
	}

	return 0
}

func writeNewRepositoryFile(ctx context.Context, dest string, inputs []string, data []byte) error {
	name, err := output.Validate(dest, inputs)
	if err != nil || name == "" {
		return errors.New("expected a new operator file path")
	}

	lock, err := output.Validate(name+repositoryLockSuffix, inputs)
	if err != nil {
		return err
	}

	if err = os.Mkdir(lock, repositoryLockMode); err != nil {
		return errors.New("destination locked")
	}
	defer func() { _ = os.Remove(lock) }()

	if _, err = os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		return errors.New("choose a new file path")
	}

	return output.Write(ctx, name, inputs, func(w io.Writer) error { _, err := w.Write(data); return err })
}

// trialPack rematches the new data set against sealed inventory evidence.
// Its result is advisory and never substitutes for a fresh scan.
func trialPack(ctx context.Context, args []string, w, stderr io.Writer) int {
	fs := flag.NewFlagSet("pack trial", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var p packSelection
	p.bind(fs)
	saved := fs.String(flagReport, "", "complete repository JSON report without previous approval")
	scope := fs.String(flagScope, string(policy.ConservativeScope), "trial coverage policy")

	var activationOnly bool
	bindChanges(fs, &activationOnly)

	fail := fs.String(flagFailOn, string(report.High), "trial threshold")

	if err := parseFlags(fs, args); err != nil {
		return requestError(err, stderr)
	}

	if fs.NArg() != 0 {
		return usageError(stderr, "unexpected positional argument")
	}

	// Full worktree reports include per-file outcomes and can exceed the
	// policy shadow limit even under the default file budget.
	const maxRepositoryTrialBytes = 256 << 20

	d, err := readPolicyReport(*saved, maxRepositoryTrialBytes, jsonconfig.ValidateRepositoryReportJSON)
	if err != nil {
		return usageError(stderr, err.Error())
	}

	if d.Run.State != report.RunComplete || d.Run.Plan.Repository == nil || len(d.Run.Targets) == 0 || d.Run.Targets[0].Analysis.Repository.Previous != "" {
		return usageError(stderr, "run a complete scan --repo or compare without --state first")
	}

	var explicit bool

	fs.Visit(func(f *flag.Flag) {
		if f.Name == flagChanges {
			explicit = true
		}
	})

	if explicit && d.Operation != report.CompareOperation {
		return usageError(stderr, "--changes requires a comparison report")
	}

	if _, err = p.load(ctx, []string{*saved}); err != nil {
		return usageError(stderr, err.Error())
	}

	if err = p.apply(&d.Run); err != nil {
		return usageError(stderr, err.Error())
	}

	run, err := report.SealRun(d.Run)
	if err != nil {
		return usageError(stderr, err.Error())
	}

	opts := policy.Options{ActivationChangesOnly: activationOnly, Scope: policy.ScopePolicy(*scope), FailAt: report.Severity(*fail), RepositoryPack: p.pin.SHA256, BlockRepositoryMatches: p.verified.BlockMatches, ReviewBelowThreshold: p.verified.ReviewBelowThreshold}
	if p.conflictsWithScope(opts.Scope, opts.ActivationChangesOnly) {
		return usageError(stderr, "trial requires conservative scope")
	}

	gate, err := policy.New(opts)
	if err != nil {
		return usageError(stderr, err.Error())
	}

	trial := gate.Evaluate(run, time.Now())

	result := struct {
		Schema   string            `json:"schema"`
		Observed report.Evaluation `json:"recorded_evaluation"`
		Trial    report.Evaluation `json:"trial_evaluation"`
		Changed  bool              `json:"decision_changed"`
	}{"scout.repository-trial/v1", d.Evaluation, trial, d.Evaluation.Decision != trial.Decision}
	if writeStructured(w, "json", result) != nil {
		return 2
	}

	return 0
}
