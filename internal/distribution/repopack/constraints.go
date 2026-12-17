package repopack

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"slices"
	"strings"

	"github.com/skarm/scout/report"
)

// Exception applies only to a signed indicator and exact inspected content.
// The entire snapshot binds changes to any selected implementation.
type Exception struct {
	ID       string `json:"id"`
	Project  string `json:"project"`
	Rule     string `json:"rule"`
	Path     string `json:"path"`
	Scope    string `json:"scope"`
	Snapshot string `json:"snapshot"`
	Reason   string `json:"reason"`
	Expires  int64  `json:"expires"`
}

const (
	maxRequiredChecks       = 128
	maxAllowedSources       = 256
	maxExceptions           = 512
	maxExceptionIDBytes     = 128
	maxExceptionReasonBytes = 512
)

func (p Pack) validConstraints(now int64) bool {
	if p.MaxAgeSeconds < 0 || p.MaxAgeSeconds > 0 && now-p.Published >= p.MaxAgeSeconds || len(p.RequiredChecks) > maxRequiredChecks || len(p.AllowedSources) > maxAllowedSources || len(p.Exceptions) > maxExceptions {
		return false
	}

	rules := map[string]bool{}

	for _, v := range p.Indicators {
		if len(p.AllowedSources) > 0 && !slices.Contains(p.AllowedSources, v.Source) {
			return false
		}

		rules[v.ID] = true
	}

	ids := map[string]bool{}
	bindings := map[[5]string]bool{}

	for _, e := range p.Exceptions {
		if !rules[e.Rule] || e.ID == "" || len(e.ID) > maxExceptionIDBytes || ids[e.ID] || e.Project == "" || len(e.Project) > report.MaxRepositoryProjectBytes || !fs.ValidPath(e.Path) || len(e.Path) > report.MaxArtifactPathBytes || e.Scope != report.RepositoryScopeActivation && e.Scope != report.RepositoryScopeFull || strings.TrimSpace(e.Reason) == "" || len(e.Reason) > maxExceptionReasonBytes || e.Expires <= p.Published || e.Expires > p.Expires {
			return false
		}

		if _, err := hex.DecodeString(e.Snapshot); err != nil || len(e.Snapshot) != sha256.Size*2 {
			return false
		}

		// The match key cannot depend on the ordering of signed exceptions.
		binding := [5]string{e.Project, e.Scope, e.Rule, e.Path, e.Snapshot}
		if bindings[binding] {
			return false
		}

		bindings[binding] = true
		ids[e.ID] = true
	}

	return true
}

func (p Pack) Deadline() int64 {
	if p.MaxAgeSeconds > 0 && p.MaxAgeSeconds < p.Expires-p.Published {
		return p.Published + p.MaxAgeSeconds
	}

	return p.Expires
}

func (p Pack) CheckPlan(plan report.InspectionPlan) error {
	if plan.Repository == nil || p.RequireFull && plan.Repository.Scope != report.RepositoryScopeFull || p.RequireStandard && plan.Name != "standard" || p.MaxCaptureBytes > 0 && (plan.Limits == nil || plan.Limits.MaxCaptureBytes > p.MaxCaptureBytes) {
		return errors.New("incompatible repository plan, rescan under the signed scope, profile and limits")
	}

	for _, required := range p.RequiredChecks {
		if !slices.ContainsFunc(plan.Checks, func(c report.InspectionCheck) bool { return c.ID == required && c.Selected && c.Available }) {
			return errors.New("rescan required with all mandatory checks available and enabled")
		}
	}

	return nil
}

func (p Pack) annotate(a *report.Analysis) {
	byID := map[string]Indicator{}
	for _, v := range p.Indicators {
		byID[v.ID] = v
	}

	type key struct{ rule, path string }

	exceptions := map[key]Exception{}

	for _, e := range p.Exceptions {
		if plan := a.Inspection.Repository; plan != nil && plan.Project == e.Project && e.Scope == plan.Scope && e.Snapshot == a.Artifact.SnapshotSHA256 {
			exceptions[key{e.Rule, e.Path}] = e
		}
	}

	for i := range a.Repository.Matches {
		m := &a.Repository.Matches[i]
		v := byID[m.ID]

		m.Confidence, m.Campaign = v.Confidence, v.Campaign
		if e, ok := exceptions[key{m.ID, m.Path}]; ok {
			m.ExceptionID, m.ExceptionUntil = e.ID, e.Expires
		}
	}
}
