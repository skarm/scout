package cli

import (
	"errors"
	"flag"

	configfile "github.com/skarm/scout/internal/commands/config"
	"github.com/skarm/scout/report"
)

func bindUnified(fs *flag.FlagSet, r *request, repo bool) {
	limits := r.settings.Scanner.Limits
	fs.IntVar(&r.budgetFiles, "max-files", limits.MaxCaptureFiles, "shared file budget, including implicit per-target limits")
	fs.IntVar(&r.budgetEntries, "max-entries", limits.MaxCaptureEntries, "shared entry budget")
	fs.Int64Var(&r.maxSize, "max-size", limits.MaxCaptureBytes, "shared capture budget in bytes, KiB, MiB or GiB")

	if repo {
		fs.StringVar(&r.policyName, "policy", "", "named signed package from operator config")
	}

	if fs.Name() == "scan" || fs.Name() == "compare" || repo && fs.Name() != "state approve" {
		fs.BoolVar(&r.showConfig, "show-config", false, "print resolved settings without scanning")
		fs.BoolVar(&r.prettyJSON, "pretty", false, "indent JSON reports")
	}
}

func (p argvPatch) mergeBudgets(s *configfile.Settings) error {
	r, h := p.values, p.present

	files, entries := r.budgetFiles, r.budgetEntries
	if !h["max-files"] {
		files = 0
	}

	if !h["max-entries"] {
		entries = 0
	}

	if !h["max-size"] {
		r.maxSize = 0
	}

	if h["max-files"] && files <= 0 || h["max-entries"] && entries <= 0 || h["max-size"] && r.maxSize <= 0 {
		return errors.New("budgets must be positive")
	}

	if files > report.MaxArtifactEntries || entries > report.MaxArtifactEntries {
		return errors.New("inventory budget exceeds 100000")
	}

	s.ExpandBudgets(files, entries, r.maxSize, h)
	s.BoundImplicitFiles(h[flagTargetFiles] || files > 0, files > 0)

	return nil
}

func (p *argvPatch) selectPolicy(s configfile.Settings) error {
	if !p.present["policy"] {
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
