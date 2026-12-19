package cli

import (
	"errors"
	"flag"

	configfile "github.com/skarm/scout/internal/commands/config"
	"github.com/skarm/scout/report"
)

const (
	flagMaxFiles   = "max-files"
	flagPolicy     = "policy"
	flagShowConfig = "show-config"
	flagPretty     = "pretty"
)

func bindUnified(fs *flag.FlagSet, r *request, repo bool) {
	limits := r.settings.Scanner.Limits
	fs.IntVar(&r.budgetFiles, flagMaxFiles, limits.MaxCaptureFiles, "shared file budget, including implicit per-target limits")
	fs.IntVar(&r.budgetEntries, flagMaxEntries, limits.MaxCaptureEntries, "shared entry budget")
	fs.Int64Var(&r.maxSize, flagMaxSize, limits.MaxCaptureBytes, "shared capture budget in bytes, KiB, MiB or GiB")

	if repo {
		fs.StringVar(&r.policyName, flagPolicy, "", "named signed package from operator config")
	}

	if fs.Name() == "scan" || fs.Name() == "compare" || repo && fs.Name() != "state approve" {
		fs.BoolVar(&r.showConfig, flagShowConfig, false, "print resolved settings without scanning")
		fs.BoolVar(&r.prettyJSON, flagPretty, false, "indent JSON reports")
	}
}

func (p argvPatch) mergeBudgets(s *configfile.Settings) error {
	r, h := p.values, p.present

	files, entries := r.budgetFiles, r.budgetEntries
	if !h[flagMaxFiles] {
		files = 0
	}

	if !h[flagMaxEntries] {
		entries = 0
	}

	if !h[flagMaxSize] {
		r.maxSize = 0
	}

	if h[flagMaxFiles] && files <= 0 || h[flagMaxEntries] && entries <= 0 || h[flagMaxSize] && r.maxSize <= 0 {
		return errors.New("budgets must be positive")
	}

	if files > report.MaxArtifactEntries || entries > report.MaxArtifactEntries {
		return errors.New("inventory budget exceeds 100000")
	}

	s.ExpandBudgets(files, entries, r.maxSize, h)
	s.BoundImplicitFiles(h[flagTargetFiles], files > 0)

	c := s.Scanner.Limits.Capture
	if (h[flagMaxFileBytes] || s.ExplicitFileSize()) && c.MaxFileBytes > c.MaxTotalBytes {
		return errors.New("max-file-size exceeds per-target-size")
	}

	return nil
}

func (p *argvPatch) selectPolicy(s configfile.Settings) error {
	if !p.present[flagPolicy] {
		return nil
	}

	v, ok := s.RepositoryPolicies[p.values.policyName]
	if !ok || v.Version < 1 {
		return errors.New("missing or incomplete named policy")
	}

	b := &p.values.repo.bundle
	b.file, b.store, b.key = v.File, v.Store, v.Key
	b.pin.Publisher, b.pin.Version, b.pin.SHA256 = v.Publisher, v.Version, v.SHA256

	return nil
}
