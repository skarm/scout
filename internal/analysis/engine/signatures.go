package engine

import (
	"context"
	"slices"

	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/signatures"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/knowledge"
	"github.com/skarm/scout/report"
)

const categorySignatureMatch = "signature-match"

//nolint:gochecknoglobals // Read-only signature category metadata shared by all scan executions.
var signatureCategoryRule = map[string]int{"malware": 0, "webshell": 1, "cryptominer": 2, "hack_tool": 3, "exploit": 3}

//nolint:gochecknoglobals // Fixed per-file check IDs for the shared signature plan.
var signatureFileRules = [...]string{ruleYR1, ruleYR2, ruleYR3, ruleYR4, ruleYR5}

func SignatureRules() []report.Rule {
	out := make([]report.Rule, 0, 5)

	for _, x := range []struct{ id, title string }{{id: ruleYR1, title: "YARA-X malware-category signature"}, {
		id:    ruleYR2,
		title: "YARA-X webshell-category signature",
	}, {
		id:    ruleYR3,
		title: "YARA-X cryptominer-category signature",
	}, {
		id:    ruleYR4,
		title: "YARA-X hack-tool or exploit-category signature",
	}, {
		id:    ruleYR5,
		title: "YARA-X uncategorized operator signature",
	}} {
		severity := report.High
		if x.id == ruleYR5 {
			severity = report.Medium
		}

		out = append(out, report.Rule{
			ID:          x.id,
			Version:     "8",
			Title:       x.title,
			Description: x.title,
			Severity:    severity,
			Category:    categorySignatureMatch,
			Method:      "embedded-yara-x",
			Limitation:  "Embedded YARA-X engine; native availability is explicit; Scout rules, 27 adapted SkillSpector rules and 8 adapted Cisco compound rules plus optional trusted operator rules. A match is not a verdict about intent; broad tool references/examples can match. Full external corpora are not bundled. Descriptor severity is a maximum; selected builtins use Scout-owned evidence tiers, never source-controlled severity metadata. Python alias/socket refinements use bounded literal spellings, not general scope or object resolution; WASM mining API combinations are Medium capability signals.",
		})
	}

	for i := range out {
		out[i] = knowledge.WithGuidance(out[i])
	}

	return out
}

func scanSignatures(ctx context.Context, docs []document.File, o signatures.Options, runtime *signatures.Runtime) signatures.Report {
	if !o.Enabled && runtime == nil {
		out, _ := signatures.Check(ctx, nil, o)
		return out
	}

	inputs := make([]signatures.Input, 0, len(docs))

	for _, d := range docs {
		m := d.Artifact().Metadata()
		inputs = append(inputs, signatures.Input{Path: m.Path, SHA256: m.SHA256, Data: d.Artifact().Content()})
	}

	var (
		out signatures.Report
		err error
	)
	if runtime == nil {
		out, err = signatures.Check(ctx, inputs, o)
	} else {
		out, err = runtime.Check(ctx, inputs)
	}

	if o.Enabled && err == nil {
		signatures.InspectViews(ctx, &out, inputs, o, runtime, func(i int) ([]source.View, bool) {
			normalized := docs[i].SecurityViews()

			views := make([]source.View, len(normalized))
			for j, v := range normalized {
				views[j] = v.View
			}

			return views, slices.ContainsFunc(docs[i].Diagnostics(), func(d report.Diagnostic) bool { return d.Code == "security_reconstruction_limit" })
		})
	}

	if err != nil && o.Enabled {
		out.Completeness = string(report.Partial)
		out.Enabled = true
	}

	return out
}

func applySignatures(r *report.Analysis, byPath map[string]document.File, collector *findingCollector, fileIndex map[string]int) {
	if !r.Signatures.Enabled {
		return
	}

	rules := SignatureRules()
	r.Rules = append(r.Rules, rules...)

	partial := r.Signatures.Completeness != string(report.Complete)
	filesDone, findings := 0, 0

	for i := range r.Signatures.Outcomes {
		step := &r.Signatures.Outcomes[i]
		observed, complete := collectSignatureMatches(*step, byPath, rules, r.Signatures.RulesSHA256, collector)
		findings += observed

		if !complete {
			partial = true

			if step.Status == report.OutcomeCompleted {
				step.Status = report.OutcomePartial
			}
		}

		if step.Status == report.OutcomeCompleted && !step.Truncated {
			filesDone++
		}

		signatureFileCoverage(r, *step, fileIndex)
	}

	status := report.OutcomeCompleted
	if partial {
		status = report.OutcomePartial

		r.Signatures.Completeness = string(report.Partial)
		r.Diagnostics = append(r.Diagnostics, report.Diagnostic{
			Code:         "yara_incomplete",
			Message:      "Requested YARA-X inspection is unavailable, limited, failed or has invalid evidence; see its fixed input plan and outcomes.",
			AffectsScope: true,
		})
	}

	r.Coverage.Checks = append(r.Coverage.Checks, report.Check{
		AnalyzerID: "yara-x",
		Version:    "2",
		Status:     status,
		FilesTotal: len(byPath),
		FilesDone:  filesDone,
		Findings:   findings,
		Detail:     "Plan and per-object outcomes are in signatures; target contents were not executed.",
	})
}

func signatureFileCoverage(r *report.Analysis, step signatures.Outcome, fileIndex map[string]int) {
	if i, ok := fileIndex[step.Path]; ok {
		fc := &r.Coverage.Files[i]

		status := step.Status
		if step.Truncated && status == report.OutcomeCompleted {
			status = report.OutcomePartial
		}

		fc.Checks = append(fc.Checks, report.FileCheck{AnalyzerID: "yara-x", Status: status})
		// Every category shares the same compiled rule set and native input plan.
		// Comparison checks the finding descriptor ID, not the backend name.
		for _, id := range signatureFileRules {
			fc.Checks = append(fc.Checks, report.FileCheck{AnalyzerID: id, Status: status})
		}

		if status != report.OutcomeCompleted {
			fc.Gaps = append(fc.Gaps, "yara:"+status)
			fc.Gaps = append(fc.Gaps, step.LimitReasons...)
		}

		return
	}
}

func collectSignatureMatches(step signatures.Outcome, byPath map[string]document.File, rules []report.Rule, rulesSHA string, collector *findingCollector) (int, bool) {
	complete := true
	observed := 0

	for _, m := range step.Matches {
		i, ok := signatureCategoryRule[m.Category]
		if !ok {
			i = 4
		}

		doc, ok := byPath[step.Path]
		if !ok || len(m.Spans) == 0 {
			complete = false
			continue
		}
		// A complete YARA-X condition is supported by all reported string spans, not
		// by pretending that one substring independently establishes that condition.
		match, valid := signatureMatch(doc, step, m)
		match.Severity = signatures.EffectiveSeverity(m)

		if !valid {
			complete = false
		}

		f, e := makeFinding(rules[i], doc, match)
		if e != nil {
			complete = false
			continue
		}

		f.ID = artifact.Hash([]byte(f.ID + "\x00" + rulesSHA + "\x00" + m.Rule))
		f.SignatureNames = []string{m.Rule}

		if description := signatures.Description(m); description != "" {
			f.Message = description
		}

		f.RelatedEvidence = append([]report.SourceRef(nil), match.Related...)
		collector.add(f)

		observed++
	}

	return observed, complete
}

// All reported string spans support one native condition. Invalid related spans
// are rejected while retaining the valid primary finding and partial status.
func signatureMatch(doc document.File, step signatures.Outcome, m signatures.Match) (check.Match, bool) {
	complete := true

	match := check.Match{Start: m.Spans[0].Start, End: m.Spans[0].End}
	for _, s := range m.Spans[1:] {
		b := doc.Artifact().Content()
		if s.Start == s.End || validateLocationSpan(doc, source.Span{Start: s.Start, End: s.End}) != nil {
			complete = false
			continue
		}

		match.Related = append(match.Related, report.SourceRef{
			Path:       step.Path,
			SHA256:     step.SHA256,
			ByteStart:  s.Start,
			ByteEnd:    s.End,
			SpanSHA256: artifact.Hash([]byte(b[s.Start:s.End])),
		})
	}

	return match, complete
}
