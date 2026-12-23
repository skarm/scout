package engine

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/signatures"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

type signatureView struct {
	index int
	view  source.View
	kind  string
}

type viewPlan struct {
	files, bytes, perFile int
	inputs                []signatures.Input
	views                 []signatureView
}

func (p *viewPlan) add(index int, view source.View, kind string) bool {
	text := view.Text()
	if text == "" {
		return true
	}

	if p.files <= 0 || len(text) > p.bytes || len(text) > p.perFile {
		return false
	}

	p.files--
	p.bytes -= len(text)
	p.views = append(p.views, signatureView{index: index, view: view, kind: kind})
	p.inputs = append(p.inputs, signatures.Input{Data: text, SHA256: artifact.Hash([]byte(text))})

	return true
}

func inspectSignatureViews(ctx context.Context, r *signatures.Report, docs []document.File, o signatures.Options, rt *signatures.Runtime) {
	plan := viewPlan{files: o.MaxFiles, bytes: o.MaxTotalBytes, perFile: o.MaxFileBytes}

	// Reserve every original first, including failed native attempts.
	for i := range r.Outcomes {
		plan.files--
		plan.bytes -= len(docs[i].Artifact().Content())
	}

	for i := range r.Outcomes {
		step := &r.Outcomes[i]
		if step.Status != report.OutcomeCompleted {
			continue
		}

		for _, diag := range docs[i].Diagnostics() {
			if diag.Code == "security_reconstruction_limit" {
				signatures.MarkIncomplete(step, diag.Code)

				r.Completeness = string(report.Partial)
			}
		}

		if !plan.collect(ctx, i, docs[i]) {
			signatures.MarkIncomplete(step, "yara_view_limit")

			r.Completeness = string(report.Partial)
		}
	}

	if len(plan.inputs) == 0 {
		return
	}
	// Operator conditions may depend on exact file bytes, offsets or external modules.
	var projected signatures.Report
	if rt != nil && len(o.ExtraRules) == 0 {
		projected, _ = rt.Check(ctx, plan.inputs)
	} else {
		o.ExtraRules = nil
		o.Rulepack = nil
		projected, _ = signatures.Check(ctx, plan.inputs, o)
	}

	for i, v := range plan.views {
		dst := &r.Outcomes[v.index]
		if i >= len(projected.Outcomes) {
			signatures.MarkIncomplete(dst, "yara_view_failed")
		} else {
			signatures.MergeView(dst, projected.Outcomes[i], v.view, v.kind)
		}

		if dst.Status != report.OutcomeCompleted || dst.Truncated {
			r.Completeness = string(report.Partial)
		}
	}
}

// Only closed, unescaped literal sequences and self-contained encodings are
// projected. Each is scanned in isolation and never evaluated as an expression.
var (
	encodedText = regexp.MustCompile(`(?:%[0-9a-fA-F]{2}){8,}|[A-Za-z0-9_+/-]{24,}={0,2}`)
	joinedText  = regexp.MustCompile(`"[^"\\\r\n]+"(?:[ \t]*\+[ \t]*"[^"\\\r\n]+")+|'[^'\\\r\n]+'(?:[ \t]*\+[ \t]*'[^'\\\r\n]+')+`)
	literalBody = regexp.MustCompile(`"([^"\r\n]+)"|'([^'\r\n]+)'`)
)

const maxViewCandidates = 256

func (p *viewPlan) collect(ctx context.Context, i int, d document.File) bool {
	if ctx.Err() != nil {
		return false
	}

	for _, v := range d.SecurityViews() {
		if !p.add(i, v.View, "normalized") {
			return false
		}
	}

	text := d.Artifact().Content()
	if !utf8.ValidString(text) {
		return true
	}

	if strings.Contains(text, "+") {
		for n, at := range joinedText.FindAllStringIndex(text, maxViewCandidates+1) {
			if n == maxViewCandidates || ctx.Err() != nil {
				return false
			}

			if at[1]-at[0] < 16 {
				continue
			}

			parts := literalBody.FindAllStringIndex(text[at[0]:at[1]], maxViewCandidates+1)
			if len(parts) > maxViewCandidates {
				return false
			}

			spans := make([]source.Span, len(parts))
			for j, b := range parts {
				spans[j] = source.Span{Start: at[0] + b[0] + 1, End: at[0] + b[1] - 1}
			}

			v, err := source.NewView(text, spans)
			if err != nil || !p.add(i, v, "literal_join") {
				return false
			}
		}
	}

	return p.collectEncoded(ctx, i, text)
}

func (p *viewPlan) collectEncoded(ctx context.Context, i int, text string) bool {
	for n, at := range encodedText.FindAllStringIndex(text, maxViewCandidates+1) {
		if n == maxViewCandidates || ctx.Err() != nil {
			return false
		}

		token := text[at[0]:at[1]]

		decoded, kind := decodeToken(token)
		if decoded == "" {
			continue
		}

		v, err := source.NewView(text, []source.Span{{Start: at[0], End: at[1]}})
		if err != nil {
			return false
		}

		v, err = v.Replace([]source.Replacement{{Span: source.Span{Start: 0, End: len(token)}, Text: decoded}})
		if err != nil || !p.add(i, v, kind) {
			return false
		}
	}

	return true
}

func decodeToken(token string) (string, string) {
	if token[0] == '%' {
		v, err := url.PathUnescape(token)
		if err == nil && printable(v) {
			return v, "percent"
		}

		return "", ""
	}

	if b, err := hex.DecodeString(token); err == nil && printable(string(b)) {
		return string(b), "hex"
	}

	enc := base64.RawStdEncoding
	if strings.ContainsAny(token, "-_") {
		enc = base64.RawURLEncoding
	}

	if strings.HasSuffix(token, "=") {
		enc = enc.WithPadding('=')
	}

	if b, err := enc.Strict().DecodeString(token); err == nil && printable(string(b)) {
		return string(b), "base64"
	}

	return "", ""
}

func printable(text string) bool {
	return utf8.ValidString(text) && !strings.ContainsFunc(text, func(r rune) bool { return r < 32 && r != '\t' && r != '\r' && r != '\n' })
}
