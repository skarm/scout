package engine

import (
	"net/url"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/document"

	"github.com/skarm/scout/report"
)

type signatureKey struct {
	path, sha, rule string
	start, end      int
}

// Correlation annotates retained findings only. Separate observations remain
// independently addressable by baselines, comparisons and gate rules.
func correlateSignatures(r *report.Analysis, docs []document.File) {
	if !r.Signatures.Enabled {
		return
	}

	keys := signatureKeys(r)
	if len(keys) == 0 {
		return
	}

	content := map[string]string{}
	for _, d := range docs {
		content[d.Artifact().Metadata().Path] = d.Artifact().Content()
	}

	byPath := map[string]report.SignatureOutcome{}
	for _, step := range r.Signatures.Outcomes {
		byPath[step.Path] = step
	}

	for i := range r.Findings {
		f := &r.Findings[i]

		src, sink, ok := flowEndpoints(f)
		if !ok {
			continue
		}

		cross := src.Path != sink.Path
		for _, ref := range []report.SourceRef{src, sink} {
			step := byPath[ref.Path]
			if ref.SHA256 != step.SHA256 {
				continue
			}

			linkEndpoint(f, keys, step, src, sink, content[ref.Path])

			if !cross {
				break
			}
		}
	}
}

func flowEndpoints(f *report.Finding) (report.SourceRef, report.SourceRef, bool) {
	var src, sink report.SourceRef
	if f.RuleID == ruleXF001 && slices.Contains(f.ContextSignals, check.SensitiveDataFlow) && len(f.RelatedEvidence) > 0 {
		src = f.RelatedEvidence[0]
		sink = flowRef(f.Location, f.Evidence)
	} else if f.Category == report.CategoryCredentialEgress {
		for _, step := range f.Trace {
			switch step.Role {
			case report.TraceSource:
				src = flowRef(step.Location, step.Evidence)
			case report.TraceSink:
				sink = flowRef(step.Location, step.Evidence)
			}
		}
	}

	return src, sink, src.Path != "" && sink.Path != ""
}

func flowRef(l report.Location, e report.Evidence) report.SourceRef {
	return report.SourceRef{Path: l.Path, SHA256: e.FileSHA256, ByteStart: l.ByteStart, ByteEnd: l.ByteEnd, SpanSHA256: e.SpanSHA256}
}

func overlapRole(m report.SignatureMatch, src, sink report.SourceRef, path, text string) string {
	has := func(role string, ref report.SourceRef) bool {
		return ref.Path == path && slices.ContainsFunc(m.Spans, func(s report.SignatureSpan) bool {
			return s.Role == role && s.Start >= ref.ByteStart && s.End <= ref.ByteEnd
		})
	}
	source := has(report.TraceSource, src)

	target := path == sink.Path && literalDestination(m, sink, text)
	switch {
	case source && target:
		return "source_and_sink"
	case src.Path == sink.Path:
		return ""
	case source:
		return report.TraceSource
	case target:
		return report.TraceSink
	default:
		return ""
	}
}

// A collector name in a payload, query, user info or neighboring call cannot
// establish the network destination. Require a direct first URL argument.
func literalDestination(m report.SignatureMatch, sink report.SourceRef, text string) bool {
	if sink.ByteEnd > len(text) {
		return false
	}

	for _, span := range m.Spans {
		if span.Role != report.TraceSink || span.Start != sink.ByteStart || span.End >= sink.ByteEnd {
			continue
		}

		rest := strings.TrimLeft(text[span.End:sink.ByteEnd], " \t\r\n")
		if len(rest) < 3 || rest[0] != '"' && rest[0] != '\'' {
			continue
		}

		raw, after, ok := strings.Cut(rest[1:], rest[:1])
		if !ok || strings.Contains(raw, "\\") {
			continue
		}

		after = strings.TrimSpace(after)
		if !strings.HasPrefix(after, ",") && !strings.HasPrefix(after, ")") {
			continue
		}

		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
			continue
		}

		start := sink.ByteEnd - len(rest) + 1
		hostStart := start + len(u.Scheme) + 3
		hostEnd := hostStart + len(u.Hostname())

		if matchesDestination(m, start, start+len(raw), hostStart, hostEnd, text) {
			return true
		}
	}

	return false
}

func signatureKeys(r *report.Analysis) map[signatureKey]string {
	keys := map[signatureKey]string{}

	for _, f := range r.Findings {
		if f.Category == categorySignatureMatch && len(f.SignatureNames) == 1 {
			keys[signatureKey{f.Location.Path, f.Evidence.FileSHA256, f.SignatureNames[0], f.Location.ByteStart, f.Location.ByteEnd}] = f.ID
		}
	}

	return keys
}

func matchesDestination(m report.SignatureMatch, start, end, hostStart, hostEnd int, text string) bool {
	for _, dest := range m.Spans {
		if dest.Role != "destination" {
			continue
		}

		if dest.Start == start && dest.End == end {
			return true
		}

		if dest.Start >= hostStart && dest.Start < hostEnd && (dest.Start == hostStart || text[dest.Start-1] == '.') && dest.End >= hostEnd && dest.End <= end {
			return true
		}
	}

	return false
}

func linkEndpoint(f *report.Finding, keys map[signatureKey]string, step report.SignatureOutcome, src, sink report.SourceRef, text string) {
	for _, m := range step.Matches {
		if m.View != "" || len(m.Spans) == 0 {
			continue
		}

		id := keys[signatureKey{step.Path, step.SHA256, m.Rule, m.Spans[0].Start, m.Spans[0].End}]
		if id == "" {
			continue
		}

		role := overlapRole(m, src, sink, step.Path, text)
		if role != "" {
			f.SignatureLinks = append(f.SignatureLinks, report.SignatureLink{FindingID: id, Role: role})
		}
	}
}
