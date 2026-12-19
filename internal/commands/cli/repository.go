package cli

import (
	"context"
	"flag"
	"io"

	"github.com/skarm/scout"
	configfile "github.com/skarm/scout/internal/commands/config"

	"github.com/skarm/scout/report"
)

const (
	flagRepo          = "repo"
	flagFiles         = "files"
	flagChanges       = "changes"
	flagState         = "state"
	flagStateKey      = "state-key"
	flagStateEnvelope = "state-envelope"
	flagHistoryDir    = "history-dir"
	flagProjectID     = "project-id"
)

const (
	repositoryLockSuffix = ".lock"
	repositoryLockMode   = 0o700
)

type repositoryRequest struct {
	bundle                                  packSelection
	scope, project                          string
	stateKey, stateEnvelope                 string
	activationOnly                          bool
	approve                                 bool
	candidate, expected, approved, previous string
	save, state, history, receipt, runID    string
}

func bindRepository(fs *flag.FlagSet, r *request) {
	r.repo.bundle.bind(fs)

	switch fs.Name() {
	case "state approve":
		r.repo.approve = true
		fs.StringVar(&r.repo.candidate, flagCandidate, "", "reviewed candidate outside project")
		fs.StringVar(&r.repo.expected, "expected-digest", "", "digest from state inspect")
		fs.StringVar(&r.repo.previous, "previous-digest", "", "current approved digest required for replacement")
	case "scan --repo":
		fs.StringVar(&r.repo.save, flagSaveCandidate, "", "write a new candidate file outside project")
		fs.StringVar(&r.repo.stateKey, flagStateKey, "", "external PEM key for a portable approval")
		fs.StringVar(&r.repo.stateEnvelope, flagStateEnvelope, "", "detached DSSE over approved record bytes")
		fs.StringVar(&r.repo.state, flagState, "", "trusted approved record")
		fs.StringVar(&r.repo.history, flagHistoryDir, "", "existing private directory for one receipt")
	case "compare --repo":
		bindChanges(fs, &r.repo.activationOnly)
	}

	fs.StringVar(&r.repo.scope, flagFiles, configfile.SelectionAll, "activation selects entry points and local dependencies")
	fs.StringVar(&r.repo.project, flagProjectID, "", "operator project identifier")
}

func approveCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	p, err := parseArgv("state approve", args, stderr, nil)
	if err != nil {
		return requestError(err, stderr)
	}

	return executeRepository(ctx, "state approve", p, stdout, stderr)
}

func executeRepository(ctx context.Context, cmd string, p argvPatch, stdout, stderr io.Writer) int {
	r, err := p.resolveRepository()
	if err != nil {
		return requestError(err, stderr)
	}

	r.settings.Policy.ActivationChangesOnly = r.repo.activationOnly
	if r.repo.approve {
		r.repo.approved, r.output = r.output, ""
	}

	for _, input := range []string{r.repo.candidate, r.repo.state, r.repo.stateKey, r.repo.stateEnvelope} {
		if input != "" {
			r.publicationInputs = append(r.publicationInputs, input)
		}
	}

	op := report.ScanOperation
	if cmd == "compare --repo" {
		op = report.CompareOperation

		if err = r.validateComparison(); err != nil && !(r.showConfig && len(r.targets) == 0) {
			return usageError(stderr, err.Error())
		}
	} else if len(r.targets) != 1 && !(r.showConfig && len(r.targets) == 0) {
		return usageError(stderr, "scan --repo requires one directory")
	}

	if r.repo.scope == configfile.SelectionAll {
		r.repo.scope = report.RepositoryScopeFull
	} else if r.repo.scope != report.RepositoryScopeActivation {
		return usageError(stderr, "--files requires all or activation")
	}

	targets := make([]scout.Target, len(r.targets))
	for i, name := range r.targets {
		targets[i], err = scout.RepositoryPath(name, scout.RepositoryOptions{Scope: r.repo.scope, ProjectID: r.repo.project})
		if err != nil {
			return usageError(stderr, "invalid local repository target")
		}
	}

	if err = r.configurePack(ctx); err != nil {
		return usageError(stderr, err.Error())
	}

	return executeRequest(ctx, r, targets, op, stdout, stderr)
}
