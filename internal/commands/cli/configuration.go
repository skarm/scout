package cli

import (
	"context"
	"errors"
	"io"

	"github.com/skarm/scout"
	configfile "github.com/skarm/scout/internal/commands/config"
	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"
)

func initConfig(_ context.Context, _ []string, stdout, _ io.Writer) int {
	_, fs := requestFlagSet("scan", io.Discard, nil)
	options := registryFor(fs)

	return writeSchema(stdout, object{"policy": object{"fail_on": options[flagFailOn].initial}, "scan": object{"profile": options[flagProfile].initial, "coverage": options[flagScope].initial}})
}

func configCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "show" {
		r, err := parseRequest("config show", args[1:], stderr)
		if err != nil {
			return requestError(err, stderr)
		}

		if len(r.targets) != 0 {
			return usageError(stderr, "config show takes no targets")
		}

		return displayConfig(ctx, r, stdout, stderr)
	}

	if len(args) == 0 || args[0] != "validate" {
		return usageError(stderr, "config validate required")
	}

	r, err := parseRequest("config validate", args[1:], stderr)
	if err != nil {
		return requestError(err, stderr)
	}

	if err := r.validateConfigCommand(ctx); err != nil {
		return usageError(stderr, err.Error())
	}

	s, err := scout.New(ctx, r.settings.Scanner)
	if err != nil {
		return usageError(stderr, err.Error())
	}
	// Scanner.Close currently releases owned resources without returning errors.
	defer func() { _ = s.Close() }()

	if writeStructured(stdout, r.format, s.InspectionPlan()) != nil {
		return 2
	}

	return 0
}

func (r *request) validateConfigCommand(ctx context.Context) error {
	if len(r.targets) != 0 {
		return errors.New("config validate has no targets")
	}

	if err := r.loadTrusted(ctx); err != nil {
		return err
	}

	if _, err := policy.New(r.settings.Policy); err != nil {
		return err
	}

	return nil
}

// Whitelist printable settings. Never encode the provider, environment or input paths.
func displayConfig(ctx context.Context, r request, out, diag io.Writer) int {
	if err := r.loadTrusted(ctx); err != nil {
		return usageError(diag, err.Error())
	}

	if _, err := policy.New(r.settings.Policy); err != nil {
		return usageError(diag, err.Error())
	}

	if err := r.settings.Scanner.Validate(); err != nil {
		return usageError(diag, err.Error())
	}

	s := r.settings.Scanner

	scope := r.settings.Policy.Scope
	if scope == "" {
		scope = policy.ConservativeScope
	}

	l := s.Limits

	if l.Capture.MaxFileBytes == report.MaxCaptureFileBytes {
		l.Capture.MaxFileBytes = min(l.Capture.MaxFileBytes, l.Capture.MaxTotalBytes)
	}

	checks := allStaticChecks()
	if s.Checks != nil {
		checks = *s.Checks
	}

	list := checkSelection{value: checks}

	fields := map[string]any{
		"profile": s.Profile, "coverage": scope, "fail_on": r.settings.Policy.FailAt,
		"workers": s.Concurrency.Workers, "target_workers": s.Concurrency.Targets, "timeout": l.Timeout.String(),
		"service_requests": l.MaxServiceRequests, "per_target_files": l.Capture.MaxFiles, "per_target_entries": l.Capture.MaxEntries, "max_file_size": l.Capture.MaxFileBytes,
		"per_target_size": l.Capture.MaxTotalBytes, "max_size": l.MaxCaptureBytes, "max_files": l.MaxCaptureFiles, "max_entries": l.MaxCaptureEntries,
		"parser_timeout": l.Analysis.ParserTimeout.String(), "checks": list.String(),
		"sources":      r.settings.OptionSources(r.settingsFlags),
		"extract_size": l.Extraction.MaxTotalBytes, "extract_depth": l.Extraction.MaxDepth, "extract_entries": l.Extraction.MaxEntries,
		"extract_objects": l.Extraction.MaxObjects, "extract_object_size": l.Extraction.MaxObjectBytes,
		"max_archive_size": l.Capture.MaxArchiveBytes, "max_findings": l.Retention.MaxFindings, "max_operations": l.Analysis.MaxOperations, "max_matches_per_rule": l.Analysis.MaxMatchesPerRule,
	}
	if r.repo.scope != "" {
		fields["files"] = map[string]string{report.RepositoryScopeFull: configfile.SelectionAll, report.RepositoryScopeActivation: configfile.SelectionActivation}[r.repo.scope]
		if r.compare.MaxChanges > 0 {
			fields["changes"] = configfile.SelectionAll
			if r.repo.activationOnly {
				fields["changes"] = configfile.SelectionActivation
			}
		}

		fields["policy"] = r.policyName
	}

	format := r.format
	if !r.settingsFlags[flagFormat] || format == "auto" || format == "text" || format == "" {
		format = "json"
	}

	if err := writeStructured(out, format, fields); err != nil {
		return 2
	}

	return 0
}
