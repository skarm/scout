package scout

import (
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/skarm/scout/report"
)

// RepositoryOptions selects the static worktree scope. Empty Scope means full.
type RepositoryOptions struct {
	// Scope selects full inventory or activation-related files only.
	Scope string
	// ProjectID optionally binds review records to an operator-defined project.
	ProjectID string
}

// RepositoryPath selects a single local worktree, excluding Git storage.
func RepositoryPath(path string, opts RepositoryOptions) (Target, error) {
	t := Path(path)
	if err := t.validate(); err != nil {
		return Target{}, errors.Join(ErrInvalidInput, err)
	}

	if opts.Scope == "" {
		opts.Scope = report.RepositoryScopeFull
	}

	if opts.Scope != report.RepositoryScopeFull && opts.Scope != report.RepositoryScopeActivation {
		return Target{}, ErrInvalidInput
	}

	if len(opts.ProjectID) > report.MaxRepositoryProjectBytes || !utf8.ValidString(opts.ProjectID) || strings.ContainsAny(opts.ProjectID, "/\\:\r\n\x00") {
		return Target{}, ErrInvalidInput
	}

	t.repository = &report.RepositoryPlan{Adapter: report.RepositoryAdapter, Version: report.RepositoryVersion, Scope: opts.Scope, Base: "declaring project or explicit static working directory", Boundary: "local worktree excluding .git, installed clients, trust and execution", Project: opts.ProjectID}

	return t, nil
}

func (t Target) repositoryPlan() *report.RepositoryPlan {
	if t.repository == nil {
		return nil
	}

	plan := *t.repository

	return &plan
}

func (s *Scanner) validateRepositoryTargets(targets []Target, op report.Operation, joint bool) error {
	for _, t := range targets {
		if t.repository == nil {
			continue
		}

		o := s.options
		if joint || op == report.ScanOperation && len(targets) != 1 || o.Download != nil || o.External != nil || o.Review != nil || o.Vulnerabilities != nil || o.Harness.Host != "" && o.Harness.Host != report.HostAuto || o.Harness.ShellHookRoot != (report.ShellHookRoot{}) {
			return errors.Join(ErrInvalidInput, errors.New("repository inspection requires local static checks, automatic host selection and a single tree or comparison pair"))
		}

		for _, other := range targets {
			if other.repository == nil || *other.repository != *t.repository {
				return errors.Join(ErrInvalidInput, errors.New("repository targets require matching scope and project"))
			}
		}
	}

	return nil
}
