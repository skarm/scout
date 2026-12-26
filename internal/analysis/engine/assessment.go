package engine

import "github.com/skarm/scout/report"

func assess(r *report.Analysis) {
	a := r.Coverage.Assessment
	if a == nil {
		a = &report.Assessment{}
		r.Coverage.Assessment = a
	}

	for _, f := range r.Artifact.Files {
		if f.Status == report.CaptureCaptured {
			a.Observe("capture", true)
		} else {
			a.Missing(report.AnalysisGap{Area: "capture", Path: f.Path, Reason: f.Status, Review: true})
		}
	}

	for _, f := range r.Coverage.Files {
		for _, u := range f.Units {
			if u.Status == report.UnitParsedLimited || u.Status == report.OutcomeCompleted {
				a.Observe("syntax", true)
				continue
			}

			a.Missing(report.AnalysisGap{Area: "syntax", Path: f.Path, Check: u.Language, Start: u.ByteStart, End: u.ByteEnd, Reason: u.Status, Review: true})
		}
	}

	assessChecks(a, r)
	assessReferences(a, r)
	assessServices(a, r)
}

func assessChecks(a *report.Assessment, r *report.Analysis) {
	for _, s := range r.Extraction.Steps {
		recordStatus(a, "extraction", s.ExtractorID, s.ParentPath, s.Status)
	}

	for _, s := range r.Extraction.Skipped {
		a.Missing(report.AnalysisGap{Area: "extraction", Reason: s.Reason, Path: s.ParentPath, Review: true})
	}

	assessPlan(a, r)

	for _, d := range r.Diagnostics {
		if d.Code == "bundle_flow_incomplete" {
			a.Missing(report.AnalysisGap{Area: "data_flow", Reason: d.Code, Check: d.AnalyzerID, Path: d.Path, Review: true})
		}
	}
}

func assessReferences(a *report.Assessment, r *report.Analysis) {
	for _, d := range r.Dependencies.Declarations {
		if d.RangeParsed {
			a.Observe("version_ranges", true)
		}

		if d.IntegrityStatus == "mismatch" || d.LockStatus == "conflict" {
			a.Missing(report.AnalysisGap{Area: "resolution", Reason: "dependency_conflict", Check: d.Ecosystem, Path: d.Source.Path, Start: d.Source.ByteStart, End: d.Source.ByteEnd, Review: true})
			continue
		}

		if d.IntegrityStatus == "verified" {
			a.Observe("integrity", true)
		} else if d.IntegrityStatus != "" {
			a.Missing(report.AnalysisGap{Area: "integrity", Reason: "integrity_" + d.IntegrityStatus, Check: d.Ecosystem, Path: d.Source.Path, Start: d.Source.ByteStart, End: d.Source.ByteEnd})
		}

		if d.LockStatus == "missing" || d.LockStatus == "unverified" {
			a.Missing(report.AnalysisGap{Area: "resolution", Reason: "lock_" + d.LockStatus, Check: d.Ecosystem, Path: d.Source.Path, Start: d.Source.ByteStart, End: d.Source.ByteEnd})
			continue
		}

		if d.LockedID == "" && (d.VersionSemantics == report.VersionUnresolved || d.VersionSemantics == report.VersionGoMinimum) {
			a.Missing(report.AnalysisGap{Area: "resolution", Reason: "unresolved_version", Check: d.Ecosystem, Path: d.Source.Path, Start: d.Source.ByteStart, End: d.Source.ByteEnd})
			continue
		}

		a.Observe("resolution", true)
	}

	for _, ref := range r.Components.References {
		if ref.Status == report.ReferenceResolved {
			a.Observe("capabilities", true)
			continue
		}

		gap := report.AnalysisGap{Area: "capabilities", Check: ref.Kind, Reason: ref.Reason, Review: true}
		if ref.Source != nil {
			gap.Path = ref.Source.Path
			gap.Start = ref.Source.ByteStart
			gap.End = ref.Source.ByteEnd
		}

		a.Missing(gap)
	}
}

func assessServices(a *report.Assessment, r *report.Analysis) {
	for _, svc := range []struct {
		id       string
		enabled  bool
		complete bool
	}{
		{"yara", r.Signatures.Enabled, r.Signatures.Completeness == string(report.Complete)},
		{"semantic", r.Semantic.Enabled, r.Semantic.Completeness == report.Complete},
		{"vulnerabilities", r.Vulnerabilities.Enabled, r.Vulnerabilities.Completeness == report.Complete},
	} {
		if svc.enabled {
			if svc.complete {
				a.Observe("services", true)
			} else {
				a.Missing(report.AnalysisGap{Area: "services", Check: svc.id, Reason: "service_incomplete", Review: true})
			}
		}
	}
}

func recordStatus(a *report.Assessment, area, check, path, status string) {
	if completedStatus(status) {
		a.Observe(area, status != report.OutcomeNotApplicable)
		return
	}

	a.Missing(report.AnalysisGap{Area: area, Check: check, Path: path, Reason: status, Review: true})
}

// Match obligations by ID, even when an analyzer emitted no coverage row.
func assessPlan(a *report.Assessment, r *report.Analysis) {
	outcomes := make(map[string]string, len(r.Validation.Outcomes))
	for _, o := range r.Validation.Outcomes {
		outcomes[o.TaskID] = o.Status
	}

	checks := make(map[string]report.Check, len(r.Coverage.Checks))
	for _, c := range r.Coverage.Checks {
		checks[c.AnalyzerID] = c
	}

	for _, t := range r.Validation.Tasks {
		if !t.Required || t.AnalyzerID == "" {
			continue
		}

		c, found := checks[t.AnalyzerID]

		status := outcomes[t.ID]
		if t.Kind != "analyzer" {
			if status == "" {
				status = "missing_outcome"
			}

			recordStatus(a, "rules", t.AnalyzerID, t.Path, status)

			continue
		}

		switch {
		case !found || status == "":
			status = "missing_outcome"
		case status == report.OutcomeNotApplicable && c.FilesTotal > 0:
			status = "unverified_applicability"
		case !completedStatus(c.Status):
			status = c.Status
		}

		recordStatus(a, "rules", t.AnalyzerID, t.Path, status)
		delete(checks, t.AnalyzerID)
	}

	for _, c := range r.Coverage.Checks {
		if _, extra := checks[c.AnalyzerID]; extra {
			recordStatus(a, "rules", c.AnalyzerID, "", c.Status)
		}
	}
}
