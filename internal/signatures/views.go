package signatures

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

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
	inputs                []Input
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
	p.inputs = append(p.inputs, Input{Data: text, SHA256: hash([]byte(text))})

	return true
}

// InspectViews reserves originals first. Both production scans and labelled
// evaluations use the same mapping, budgets and built-in-only projection path.
func InspectViews(ctx context.Context, r *Report, inputs []Input, o Options, rt *Runtime, normalized func(int) ([]source.View, bool)) {
	plan := viewPlan{files: o.MaxFiles, bytes: o.MaxTotalBytes, perFile: o.MaxFileBytes}

	// Reserve every original first, including failed native attempts.
	for i := range r.Outcomes {
		plan.files--
		plan.bytes -= len(inputs[i].Data)
	}

	for i := range r.Outcomes {
		step := &r.Outcomes[i]
		if step.Status != report.OutcomeCompleted {
			continue
		}

		views, limited := normalized(i)
		if limited {
			MarkIncomplete(step, "security_reconstruction_limit")

			r.Completeness = string(report.Partial)
		}

		if !plan.collect(ctx, i, inputs[i].Data, views) {
			MarkIncomplete(step, "yara_view_limit")

			r.Completeness = string(report.Partial)
		}
	}

	if len(plan.inputs) == 0 {
		return
	}
	// Operator conditions may depend on exact file bytes, offsets or external modules.
	var projected Report
	if rt != nil && len(o.ExtraRules) == 0 {
		projected, _ = rt.Check(ctx, plan.inputs)
	} else {
		o.ExtraRules = nil
		o.Rulepack = nil
		projected, _ = Check(ctx, plan.inputs, o)
	}

	for i, v := range plan.views {
		dst := &r.Outcomes[v.index]
		if i >= len(projected.Outcomes) {
			MarkIncomplete(dst, "yara_view_failed")
		} else {
			MergeView(dst, projected.Outcomes[i], v.view, v.kind)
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

func (p *viewPlan) collect(ctx context.Context, i int, text string, views []source.View) bool {
	if ctx.Err() != nil {
		return false
	}

	for _, v := range views {
		if !p.add(i, v, "normalized") {
			return false
		}
	}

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
	decodedCount := 0

	for offset := 0; offset < len(text); {
		if ctx.Err() != nil {
			return false
		}

		at := encodedText.FindStringIndex(text[offset:])
		if at == nil {
			break
		}

		at[0] += offset
		at[1] += offset
		offset = at[1]
		token := text[at[0]:at[1]]

		decoded, kind := decodeToken(token)
		if decoded == "" {
			continue
		}

		decodedCount++
		if decodedCount > maxViewCandidates {
			return false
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
