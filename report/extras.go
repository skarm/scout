package report

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

func writeExtras(b *strings.Builder, r Analysis, evaluation Evaluation, md bool) {
	q := strconv.QuoteToASCII
	heading := "\nReview controls\n"

	if md {
		q = mdCode
		heading = "### Review controls\n\n"
	}

	b.WriteString(heading)

	if len(evaluation.Suppressed) != 0 {
		_, _ = fmt.Fprintf(b, "Operator-approved exemptions: %d. Findings are retained below.\n\n", len(evaluation.Suppressed))

		for _, s := range evaluation.Suppressed {
			_, _ = fmt.Fprintf(b, "Approved occurrence %s by %s entry %d until %s.\n\n", q(s.FindingID), q(s.Kind), s.EntryIndex, q(s.Expires))
		}
	}

	_, _ = fmt.Fprintf(b, "Metadata review: %s; %d parsed/candidate documents. Syntax does not establish runtime activation.\n\n", q(string(r.Metadata.Completeness)), len(r.Metadata.Files))

	for _, f := range r.Metadata.Files {
		_, _ = fmt.Fprintf(b, "Metadata %s (%s, %s): %s.\n\n", q(f.Path), q(f.Format), q(f.Status), q(strings.Join(f.Issues, ", ")))
	}

	writeSignatureExtras(b, r, q)
	writeRelatedExtras(b, r, q)
}

func writeSignatureExtras(b *strings.Builder, r Analysis, q func(string) string) {
	if r.Signatures.Enabled {
		_, _ = fmt.Fprintf(b, "YARA: %s; %d planned objects; rules %s. Engine absence is not a clean result.\n\n", q(r.Signatures.Completeness), len(r.Signatures.Outcomes), q(r.Signatures.RulesSHA256))
		if p := r.Signatures.Rulepack; p != nil {
			_, _ = fmt.Fprintf(b, "Rulepack %s, version %s, ABI %s; artifact SHA256 %s; source SHA256 %s. Publisher authentication is not implied.\n\n", q(p.ID), q(p.Version), q(p.ABI), q(p.SHA256), q(p.RulesSHA256))
		}

		for _, o := range r.Signatures.Outcomes {
			if o.Status != OutcomeCompleted || o.Truncated {
				_, _ = fmt.Fprintf(b, "YARA object %s: %s.\n\n", q(o.Path), q(o.Status))
				if o.Truncated || len(o.LimitReasons) > 0 {
					_, _ = fmt.Fprintf(b, "YARA evidence incomplete (%s).\n\n", q(strings.Join(o.LimitReasons, ", ")))
				}
			}
		}
	}
}

func writeRelatedExtras(b *strings.Builder, r Analysis, q func(string) string) {
	for _, f := range r.Findings {
		if len(f.RelatedEvidence) > 0 {
			_, _ = fmt.Fprintf(b, "Related captured evidence for %s (not a runtime flow):\n\n", q(f.ID))
		}

		for _, ref := range f.RelatedEvidence {
			_, _ = fmt.Fprintf(b, "%s bytes %d..%d, SHA256 %s.\n\n", q(ref.Path), ref.ByteStart, ref.ByteEnd, q(ref.SpanSHA256))
		}

		for _, link := range f.SignatureLinks {
			_, _ = fmt.Fprintf(b, "YARA finding %s overlaps %s evidence for %s.\n\n", q(link.FindingID), q(link.Role), q(f.ID))
		}

		if len(f.SignatureNames) > 0 {
			_, _ = fmt.Fprintf(b, "YARA signature names for %s: %s.\n\n", q(f.ID), q(strings.Join(f.SignatureNames, ", ")))
		}
	}
}

func writeVulnerabilityExtras(b *strings.Builder, r Analysis, q func(string) string) {
	if !r.Vulnerabilities.Enabled {
		b.WriteString("Known-vulnerability lookup: disabled; no claim of CVE coverage.\n\n")
	} else {
		_, _ = fmt.Fprintf(b, "Known-vulnerability lookup: %s, completeness %s, queries %d, matches %d; query time %s.\n\n", q(r.Vulnerabilities.Source), q(string(r.Vulnerabilities.Completeness)), len(r.Vulnerabilities.Queries), len(r.Vulnerabilities.Matches), q(r.Vulnerabilities.QueriedAt))

		coordinates := make(map[string]string, len(r.Vulnerabilities.Queries))
		for _, query := range r.Vulnerabilities.Queries {
			coordinates[query.DependencyID] = query.DependencyID
			if query.Name != "" && query.Version != "" {
				coordinates[query.DependencyID] = query.Ecosystem + ":" + query.Name + "@" + query.Version
			}
		}

		byID := dependencyIndex(r.Dependencies.Declarations)
		for _, v := range r.Vulnerabilities.Matches {
			packages := make([]string, 0, len(v.DependencyIDs))
			for _, id := range v.DependencyIDs {
				label := advisoryLabel(id, coordinates, byID)
				packages = append(packages, label)
			}

			if v.Kind == AdvisoryMaliciousPackage {
				_, _ = fmt.Fprintf(b, "Malicious-package advisory %s matches captured exact coordinate(s) %s; source %s, revision %s, URL %s, modified %s; not proof of installation or execution.\n\n", q(v.ID), q(strings.Join(packages, ", ")), q(v.Source.Name), q(v.Source.Revision), q(v.Source.URL), q(v.DatabaseModified))
			} else if v.Source != (AdvisorySource{}) {
				_, _ = fmt.Fprintf(b, "Advisory %s matches captured exact coordinate(s) %s; source %s, revision %s, URL %s; not proof of exploitability.\n\n", q(v.ID), q(strings.Join(packages, ", ")), q(v.Source.Name), q(v.Source.Revision), q(v.Source.URL))
			} else {
				_, _ = fmt.Fprintf(b, "Advisory %s matches captured exact coordinate(s) %s; not proof of exploitability.\n\n", q(v.ID), q(strings.Join(packages, ", ")))
			}

			writeAdvisoryDetail(b, v, q)
		}

		for _, v := range r.Vulnerabilities.Queries {
			if v.Status == OutcomeBundledMatch {
				_, _ = fmt.Fprintf(b, "Partial advisory coverage for %s: matched the bundled subset.\n\n", q(coordinates[v.DependencyID]))
			} else if !AdvisoryQueryComplete(v.Status) {
				_, _ = fmt.Fprintf(b, "Unchecked dependency %s: %s.\n\n", q(coordinates[v.DependencyID]), q(v.Status))
			}
		}
	}
}

func writeAdvisoryDetail(b *strings.Builder, v Vulnerability, q func(string) string) {
	if v.Severity != "" || v.Summary != "" || len(v.Aliases) > 0 {
		_, _ = fmt.Fprintf(b, "Advisory details (%s): %s %s\n\n", q(string(v.Severity)), q(v.Summary), q(strings.Join(v.Aliases, ", ")))
	}
}

// Bound traversal even for reports supplied by external callers.
func npmAdvisoryPath(d Dependency, byID map[string]Dependency) string {
	var names []string
	for len(names) < 32 && d.NPMParentID != "" {
		parent, ok := byID[d.NPMParentID]
		if !ok || parent.Source.Path != d.Source.Path || parent.Source.SHA256 != d.Source.SHA256 || parent.Ecosystem != EcosystemNPM {
			break
		}

		names = append(names, parent.Module+"@"+parent.DeclaredVersion)
		if parent.Directness == "direct" {
			slices.Reverse(names)
			return " via " + strings.Join(names, " -> ")
		}

		d = parent
	}

	return " (indirect, path unknown)"
}

func dependencyIndex(declarations []Dependency) map[string]Dependency {
	byID := make(map[string]Dependency, len(declarations))
	for _, d := range declarations {
		byID[d.ID] = d
	}

	return byID
}

func advisoryLabel(id string, coordinates map[string]string, byID map[string]Dependency) string {
	label := coordinates[id]
	if label == "" {
		label = id
	}

	if d := byID[id]; d.Ecosystem == EcosystemNPM && d.Directness == "indirect" {
		label += npmAdvisoryPath(d, byID)
	}

	return label
}
