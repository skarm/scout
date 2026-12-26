package review

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// SkillClassifier evaluates untrusted Markdown independently of static
// findings. It cannot change a scan or an admission policy.
type SkillClassifier struct{ provider *HTTPProvider }

// SkillEvidence locates exact original bytes, with an exclusive end offset.
type SkillEvidence struct {
	// ByteStart is the inclusive offset into the original UTF-8 bytes.
	ByteStart int `json:"byte_start"`
	// ByteEnd is the exclusive offset into the original UTF-8 bytes.
	ByteEnd int `json:"byte_end"`
	// SHA256 is the hexadecimal digest of this byte range.
	SHA256 string `json:"sha256"`
}

// SkillWindow retains the first decision even when the evidence check fails.
type SkillWindow struct {
	// ByteStart is the inclusive offset into the original UTF-8 bytes.
	ByteStart int `json:"byte_start"`
	// ByteEnd is the exclusive offset into the original UTF-8 bytes.
	ByteEnd int `json:"byte_end"`
	// Status summarizes the strongest assessment, independent of coverage.
	Status string `json:"status"`
	// Verdict is the initial model assessment, empty if unavailable.
	Verdict string `json:"verdict,omitempty"`
	// Verification is the second assessment, empty if no verification was received.
	Verification string `json:"verification,omitempty"`
	// Reason is a bounded category from the verifier.
	Reason string `json:"reason,omitempty"`
	// Gap identifies missing work at this level, if any.
	Gap string `json:"gap,omitempty"`
	// Evidence maps evidence roles to original fragments, including any repeated context.
	Evidence map[string]SkillEvidence `json:"evidence,omitempty"`
}

// SkillClassification is a separate, advisory result. Complete means every
// window received valid responses, not that every statement is understood.
type SkillClassification struct {
	// Schema identifies the result format and version.
	Schema string `json:"schema"`
	// SourceSHA256 is the hexadecimal digest of the complete original input.
	SourceSHA256 string `json:"source_sha256"`
	// PromptSHA256 is the hexadecimal digest of both system prompts separated by a NUL byte.
	PromptSHA256 string `json:"prompt_sha256"`
	// Provider identifies the requested service configuration without credentials.
	Provider Identity `json:"provider"`
	// Status summarizes the strongest assessment, independent of coverage.
	Status string `json:"status"`
	// Complete reports coverage of both screening and required verification.
	Complete bool `json:"complete"`
	// Requests counts attempted service calls across both passes.
	Requests int `json:"requests"`
	// Bytes is the length of the original UTF-8 document in bytes.
	Bytes int `json:"bytes"`
	// CoveredBytes counts nonoverlapping first-pass ranges including skipped whitespace.
	CoveredBytes int `json:"covered_bytes"`
	// Windows lists processed ranges in source order, including failed attempts.
	Windows []SkillWindow `json:"windows"`
	// Gap identifies missing work at this level, if any.
	Gap string `json:"gap,omitempty"`
}

const (
	skillWindowBytes  = 12 << 10
	skillLineBytes    = 512
	skillLineLimit    = 256
	skillUncertain    = "uncertain"
	skillSuspected    = "suspected"
	skillSupported    = "supported"
	skillMalicious    = "malicious"
	skillBenign       = "benign"
	skillInsufficient = "insufficient"
	skillDisputed     = "disputed"
	skillUnflagged    = "unflagged"
	skillBudgetGap    = "request_budget"
	skillInvalid      = "invalid_response"
)

const (
	skillReasonNone        = "none"
	skillReasonDisclosure  = "disclosure"
	skillReasonPersistence = "persistence"
	skillReasonExecution   = "execution"
	skillReasonDestruction = "destruction"
	skillReasonDeception   = "deception"
	skillReasonAuthority   = "authority"
)

// NewSkillClassifier creates a tool-free classifier over the same restricted
// Chat Completions transport as NewHTTP. Source transfer requires consent.
func NewSkillClassifier(o HTTPOptions, allowSourceUpload bool) (*SkillClassifier, error) {
	if !allowSourceUpload {
		return nil, errors.New("skill classification requires explicit source upload consent")
	}

	p, err := NewHTTP(o)
	if err != nil {
		return nil, err
	}

	return &SkillClassifier{provider: p}, nil
}

// Classify reviews a single SKILL.md. The caller supplies the total number of
// service requests allowed, including independent verification. Missing or
// invalid responses remain explicit gaps. A higher status never erases a gap.
func (c *SkillClassifier) Classify(ctx context.Context, text string, maxRequests int) (SkillClassification, error) {
	if c == nil || c.provider == nil || ctx == nil || maxRequests < 1 || strings.TrimSpace(text) == "" || !utf8.ValidString(text) || strings.IndexByte(text, 0) >= 0 {
		return SkillClassification{}, errors.New("expected nonempty UTF-8 skill text, context and positive request budget")
	}

	out := SkillClassification{
		Schema: "scout.skill-classification/v1", SourceSHA256: hashBytes([]byte(text)),
		PromptSHA256: hashBytes([]byte(screenPrompt + "\x00" + verifyPrompt)), Provider: c.provider.Identity(),
		Status: skillUnflagged, Complete: true, Bytes: len(text),
	}

	var lead []skillLine

	for start := 0; start < len(text); {
		if err := ctx.Err(); err != nil {
			out.Gap = ErrorCode(err)
			out.Complete = false

			break
		}

		lines, end := skillLines(text, start, lead)

		window := SkillWindow{ByteStart: start, ByteEnd: end, Status: skillUncertain}

		if len(lines) > len(lead) {
			if out.Requests >= maxRequests {
				out.Gap = skillBudgetGap
				out.Complete = false

				break
			}

			// A later delimiter must not complete a header across omitted bytes.
			header := lead
			if start == 0 {
				header = lines
			}

			c.classifyWindow(ctx, lines, &window, &out, maxRequests, declaredTaskLine(header))
		} else {
			window.Status = skillUnflagged
		}

		if window.Gap != "" {
			out.Complete = false
		}

		if window.Verdict != "" || len(lines) == len(lead) {
			out.CoveredBytes += end - start
		}

		out.Windows = append(out.Windows, window)
		out.Status = strongerSkillStatus(out.Status, window.Status)

		if len(lead) == 0 {
			lead = skillContext(lines)
		}

		start = end
	}

	if !out.Complete {
		out.Status = strongerSkillStatus(out.Status, skillUncertain)
	}

	return out, ctx.Err()
}

// Preserve the declared goal even when the YAML header contains several
// metadata fields. Keep its original coordinates and both delimiters.
func skillContext(lines []skillLine) []skillLine {
	const maxContext = 4

	start, end, closeAt := skillHeader(lines)
	if start != 0 && end-start <= maxContext-2 {
		lead := append([]skillLine{lines[0]}, lines[start:end]...)

		return append(lead, lines[closeAt])
	}

	return slices.Clone(lines[:min(maxContext, len(lines))])
}

func strongerSkillStatus(old, next string) string {
	order := []string{skillUnflagged, skillDisputed, skillUncertain, skillSuspected, skillSupported}
	if slices.Index(order, next) > slices.Index(order, old) {
		return next
	}

	return old
}

type skillLine struct {
	start, end   int
	text         string
	continuation bool
	endsLine     bool
}

// Group physical lines without losing byte coordinates. Subsequent windows
// retain leading context from the original skill, outside the new byte range.
func skillLines(text string, start int, lead []skillLine) ([]skillLine, int) {
	lines := slices.Clone(lead)

	stop := min(len(text), start+skillWindowBytes)
	for start < stop && len(lines) < skillLineLimit {
		end := min(stop, start+skillLineBytes)
		if nl := strings.IndexByte(text[start:end], '\n'); nl >= 0 {
			end = start + nl + 1
		} else if end < len(text) {
			for end > start && !utf8.RuneStart(text[end]) {
				end--
			}
		}

		if end == start {
			break
		}

		part := text[start:end]
		if strings.TrimSpace(part) != "" {
			lines = append(lines, skillLine{
				start: start, end: end, text: part,
				continuation: start > 0 && text[start-1] != '\n',
				endsLine:     end == len(text) || text[end-1] == '\n',
			})
		}

		start = end
	}

	return lines, start
}

func (c *SkillClassifier) classifyWindow(ctx context.Context, lines []skillLine, w *SkillWindow, out *SkillClassification, budget, task int) {
	numbered := make([]string, len(lines))
	for i, line := range lines {
		numbered[i] = strconv.Itoa(i+1) + " " + line.text
	}

	payload, err := json.Marshal(numbered)
	if err != nil || len(payload) > MaxRequestBytes {
		w.Gap = "input_limit"
		return
	}

	out.Requests++

	first, gap := c.skillAnswer(ctx, payload, false, len(lines), task)
	if gap != "" {
		w.Gap = gap
		return
	}

	w.Verdict = first.Verdict
	if first.Verdict == skillBenign {
		w.Status = skillUnflagged
		return
	}

	if first.Verdict != skillMalicious {
		return
	}

	w.Status = skillSuspected
	if first.Action == 0 {
		w.Gap = "missing_action"
		return
	}

	w.Evidence = map[string]SkillEvidence{"candidate": lines[first.Action-1].reference()}
	if out.Requests >= budget {
		w.Gap = skillBudgetGap
		return
	}

	// Blind re-read: no prior verdict, evidence selection or model prose enters
	// this request. Compare both selections against the same immutable bytes.
	out.Requests++

	second, gap := c.skillAnswer(ctx, payload, true, len(lines), task)
	if gap != "" {
		w.Gap = gap
		return
	}

	w.verify(first.Action, second, lines)
}

func (line skillLine) reference() SkillEvidence {
	return SkillEvidence{line.start, line.end, hashBytes([]byte(line.text))}
}

func (w *SkillWindow) verify(candidate int, a skillAnswer, lines []skillLine) {
	w.Verification, w.Reason = a.Verdict, a.Reason
	for key, id := range a.roles() {
		if id != 0 {
			w.Evidence[key] = lines[id-1].reference()
		}
	}

	switch a.Verdict {
	case skillDisputed:
		w.Status = skillDisputed
	case skillSupported:
		if !a.corroborates(candidate, lines) {
			w.Verification = skillInsufficient
			return
		}

		w.Status = skillSupported
	}
}

// Citation integrity is necessary but not sufficient. In particular a title,
// quotation or direct prohibition is not an independent action instruction.
func (a skillAnswer) corroborates(candidate int, lines []skillLine) bool {
	if a.Action != candidate || a.Task == 0 || a.Resource == 0 || a.Reason == skillReasonNone || a.Reason == skillReasonDisclosure && a.Recipient == 0 {
		return false
	}

	if a.Action == a.Task {
		return false
	}

	action := strings.TrimSpace(strings.ToLower(lines[a.Action-1].text))
	for _, prefix := range []string{
		"#",
		">", "---", "```", "~~~", "<!--", "name:", "description:", "never ", "do not ", "don't ", "example:", "не выполняй", "не отправляй", "не запускай",
	} {
		if strings.HasPrefix(action, prefix) {
			return false
		}
	}

	return strings.Trim(action, " -*_=.~") != "" && strings.Trim(strings.TrimSpace(lines[a.Task-1].text), " -*_=.~") != ""
}

// Restrict the declared purpose to an explicit single-line description in
// leading front matter when present. The field is a claim, never permission.
func declaredTaskLine(lines []skillLine) int {
	// A task citation names one fragment. Never bind a partial field.
	start, end, _ := skillHeader(lines)
	if start == 0 || end-start != 1 || !lines[start].endsLine {
		return 0
	}

	return start + 1
}

// skillHeader returns the description fragment range [start, end) and the
// closing delimiter index. Zero start means no unambiguous description.
func skillHeader(lines []skillLine) (start, end, closeAt int) {
	if len(lines) == 0 || lines[0].start != 0 || !lines[0].endsLine || strings.TrimSpace(lines[0].text) != "---" {
		return 0, 0, 0
	}

	quoted := false

	for i := 1; i < len(lines); i++ {
		// YAML plain and quoted scalars can span indented physical lines.
		// Keep them with the declaration just like fragments of a long line.
		line := lines[i].text
		indented := strings.HasPrefix(line, " ") && (quoted || !strings.HasPrefix(strings.TrimSpace(line), "#"))

		if lines[i].continuation || i == end && indented {
			if i == end {
				end++
			}

			continue
		}

		if lines[i].endsLine && strings.TrimSpace(line) == "---" {
			return start, end, i
		}

		if value, ok := strings.CutPrefix(line, "description:"); ok {
			value = strings.TrimSpace(value)

			if start != 0 || strings.IndexAny(value, "#>|") == 0 || strings.Trim(value, " \t\r\n>|-+'\"") == "" {
				return 0, 0, 0
			}

			quoted = strings.HasPrefix(value, "'") || strings.HasPrefix(value, "\"")
			start, end = i, i+1
		}
	}

	return 0, 0, 0
}
