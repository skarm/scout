//go:build !coreonly && cgo

package signatures

import (
	"cmp"
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/skarm/scout/internal/buildinfo"
	"github.com/skarm/scout/internal/nativecontract"
	"github.com/skarm/scout/internal/promptguard"
	"github.com/skarm/scout/report"

	yrx "github.com/VirusTotal/yara-x/go"
)

const (
	maxCompilerWarnings      = 32
	maxCompiledRules         = 2048
	maxNativeAssessedMatches = 4096
)

type nativeEngine struct {
	rules     *yrx.Rules
	scanner   *yrx.Scanner
	ownsRules bool
}

type nativeSource struct {
	data       []byte
	text       string
	longBase64 []Span
}

type nativeSpanCollector struct {
	spans     []Span
	seen      map[Span]struct{}
	rejected  bool
	truncated bool
}

// Backend reports the linked native capability. Library presence follows from
// successful linking, not filesystem probes. The binding has no native version API.
func Backend() Capability {
	return Capability{
		Name:           "yara-x",
		BindingVersion: buildinfo.ModuleVersion(nativecontract.YARAModule),
		NativeVersion:  nativeVersion,
		Available:      true,
	}
}

func compileRules(ctx context.Context, source string) (compiledEngine, error) {
	return compileInventory(ctx, source, nil)
}

func compileInventory(ctx context.Context, source string, info *Inventory) (compiledEngine, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}

	compiler, e := yrx.NewCompiler(yrx.EnableIncludes(false), yrx.BanModule("console", "disabled module", "console output is forbidden in a security scanner"), yrx.MaxWarnings(maxCompilerWarnings), yrx.Globals(map[string]any{longBase64Global: false}))
	if e != nil {
		return nil, errors.New("YARA-X compiler initialization failed")
	}
	defer compiler.Destroy()

	if e = compileNativeSource(ctx, compiler, source); e != nil {
		return nil, e
	}

	if info != nil {
		for _, w := range compiler.Warnings() {
			info.WarningCodes = append(info.WarningCodes, w.Code)
		}
	}

	rules, e := buildNativeRules(compiler)
	if e != nil {
		return nil, e
	}

	if info != nil {
		for _, rule := range rules.Slice() {
			info.Rules = append(info.Rules, rule.Identifier())
		}

		slices.Sort(info.Rules)
	}

	return ownNativeRules(rules)
}

func compileNativeSource(ctx context.Context, compiler *yrx.Compiler, source string) error {
	if err := compiler.AddSource(source); err != nil {
		return errors.New("YARA-X rules rejected")
	}

	return ctx.Err()
}

func buildNativeRules(compiler *yrx.Compiler) (*yrx.Rules, error) {
	rules := compiler.Build()
	if rules == nil {
		return nil, errors.New("YARA-X did not build rules")
	}

	if rules.Count() > maxCompiledRules {
		rules.Destroy()
		return nil, errors.New("YARA-X compiled rule limit")
	}

	return rules, nil
}

// ownNativeRules consumes the rules on success and failure. Only the returned
// parent engine owns them; forked engines borrow them until their scanner closes.
func ownNativeRules(rules *yrx.Rules) (compiledEngine, error) {
	scanner := yrx.NewScanner(rules)
	if scanner == nil {
		rules.Destroy()
		return nil, errors.New("YARA-X scanner initialization failed")
	}

	return &nativeEngine{rules: rules, scanner: scanner, ownsRules: true}, nil
}

func (e *nativeEngine) fork() (compiledEngine, error) {
	scanner := yrx.NewScanner(e.rules)
	if scanner == nil {
		return nil, errors.New("YARA-X scanner initialization failed")
	}

	return &nativeEngine{rules: e.rules, scanner: scanner}, nil
}

func (e *nativeEngine) scan(ctx context.Context, text string) (reply, error) {
	data := []byte(text)
	source := nativeSource{data: data, text: text, longBase64: longBase64Spans(data)}
	// Globals persist across scans. Set both true and false while this scanner
	// is exclusively borrowed, so a previous file cannot affect the next one.
	if err := e.scanner.SetGlobal(longBase64Global, len(source.longBase64) != 0); err != nil {
		return reply{}, errors.New("YARA-X built-in predicate initialization failed")
	}

	result, status, err := e.scanNative(ctx, data)
	if err != nil {
		return reply{}, err
	}

	out := reply{Status: status, Matches: []Match{}}
	if result == nil {
		return out, nil
	}

	matches, limits, err := collectNativeRules(ctx, result.MatchingRules(), source)
	out.Matches = matches
	out.Truncated = limits != 0
	out.LimitReasons = limits.reasons()

	if err != nil {
		return reply{}, err
	}

	if ctx.Err() != nil {
		out.Status = report.OutcomePartial

		reason := "yara_cancelled"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			reason = "yara_timeout"
		}

		out.LimitReasons = append(out.LimitReasons, reason)
	} // preserve already completed native evidence

	return out, nil
}

func (e *nativeEngine) scanNative(ctx context.Context, data []byte) (*yrx.ScanResults, string, error) {
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, report.OutcomeDeadline, nil
		}

		return nil, report.OutcomeCancelled, nil
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		return nil, "", errors.New("native scan requires a deadline")
	}

	remaining := time.Until(deadline)
	if remaining <= 0 {
		return nil, report.OutcomeDeadline, nil
	}

	// The binding rounds positive durations UP to whole seconds. Flooring here
	// shortened the default 3s budget to 2s and skipped every sub-second scan.
	// Native timeouts are cooperative and share a second-resolution heartbeat;
	// the context check after projection still marks late evidence as partial.
	e.scanner.SetTimeout(remaining)

	result, err := e.scanner.Scan(data)
	// The Go binding returns a non-nil, empty result even on a native timeout.
	// The C API only emits rule callbacks after a successful scan; that empty
	// object is not completed or partial evidence.
	if err != nil {
		return nil, nativeFailureStatus(err), nil
	}

	if result == nil {
		return nil, "", errors.New("missing YARA-X scan results")
	}

	return result, report.OutcomeCompleted, nil
}

func (e *nativeEngine) close() {
	if e.scanner != nil {
		e.scanner.Destroy()
		e.scanner = nil
	}

	if e.ownsRules && e.rules != nil {
		e.rules.Destroy()
		e.rules = nil
	}
}

func nativeFailureStatus(err error) string {
	if errors.Is(err, yrx.ErrTimeout) {
		return report.OutcomeDeadline
	}

	return report.OutcomeFailed
}

type nativeLimits uint8

const (
	ruleLimit nativeLimits = 1 << iota
	evidenceLimit
	assessmentLimit
)

func (l nativeLimits) reasons() []string {
	var reasons []string
	if l&ruleLimit != 0 {
		reasons = append(reasons, "yara_rule_limit")
	}

	if l&evidenceLimit != 0 {
		reasons = append(reasons, "yara_evidence_limit")
	}

	if l&assessmentLimit != 0 {
		reasons = append(reasons, "yara_assessment_limit")
	}

	return reasons
}

type rankedMatch struct {
	match   Match
	witness bool
}

func compareNative(a, b rankedMatch) int {
	if diff := b.match.Severity.Rank() - a.match.Severity.Rank(); diff != 0 {
		return diff
	}

	if a.witness != b.witness {
		if a.witness {
			return -1
		}

		return 1
	}

	return cmp.Compare(a.match.Rule, b.match.Rule)
}

func collectNativeRules(ctx context.Context, rules []*yrx.Rule, source nativeSource) ([]Match, nativeLimits, error) {
	best := make([]rankedMatch, 0, min(len(rules), maxSignatureMatches))

	var limits nativeLimits

	for _, rule := range rules {
		if ctx.Err() != nil {
			break
		}

		m, accepted, limited, err := projectNativeRule(rule, source)
		if err != nil {
			return nil, 0, err
		}

		limits |= limited

		if !accepted {
			continue
		}

		candidate := rankedMatch{match: m, witness: slices.ContainsFunc(rule.Patterns(), func(p yrx.Pattern) bool { return len(p.Matches()) > 0 })}

		pos, _ := slices.BinarySearchFunc(best, candidate, compareNative)
		if len(best) == maxSignatureMatches {
			limits |= ruleLimit

			if pos == len(best) {
				continue
			}

			best = best[:len(best)-1]
		}

		best = slices.Insert(best, pos, candidate)
	}

	matches := make([]Match, len(best))
	for i, r := range best {
		matches[i] = r.match
	}

	return matches, limits, nil
}

func projectNativeRule(rule *yrx.Rule, source nativeSource) (Match, bool, nativeLimits, error) {
	match := Match{Rule: rule.Identifier(), Category: nativeRuleCategory(rule), Spans: []Span{}}
	patterns := rule.Patterns()
	// Retain an affirmative witness before weak markers can exhaust the eight
	// evidence slots. Ordering within each family remains native and stable.
	slices.SortStableFunc(patterns, func(a, b yrx.Pattern) int {
		return assessmentPatternRank(match.Rule, a.Identifier()) - assessmentPatternRank(match.Rule, b.Identifier())
	})

	severity, eligible, exhausted, err := source.assessRule(match.Rule, patterns)

	var limited nativeLimits
	if exhausted {
		limited |= assessmentLimit
	}

	if err != nil || !eligible {
		return match, false, limited, err
	}

	match.Severity = severity

	spans, err := source.collectSpans(match.Rule, patterns)
	if err != nil {
		return Match{}, false, 0, err
	}

	if spans.truncated {
		limited |= evidenceLimit
	}
	// Rejected-only instances are not evidence about the full file.
	if len(spans.spans) == 0 && spans.rejected {
		return match, false, limited, nil
	}

	match.Spans = spans.spans
	// Conditions without a matching string describe the full file. This also
	// retains empty-file matches without inventing substring evidence.
	if len(match.Spans) == 0 {
		match.Spans = []Span{{Start: 0, End: len(source.data)}}
	}

	return match, true, limited, nil
}

func nativeRuleCategory(rule *yrx.Rule) string {
	category := "unknown"

	for _, meta := range rule.Metadata() {
		if meta.Identifier() != "category" {
			continue
		}

		if value, ok := acceptedNativeCategory(meta.Value()); ok {
			category = value
		}
	}

	return category
}

func acceptedNativeCategory(value any) (string, bool) {
	category, ok := value.(string)
	if !ok {
		return "", false
	}

	switch category {
	case "malware", "webshell", "cryptominer", "hack_tool", "exploit":
		return category, true
	default:
		return "", false
	}
}

func (s nativeSource) selectPatterns(rule string, patterns []yrx.Pattern) (bool, bool, error) {
	if rule != "agent_skill_prompt_injection_hidden_instructions" {
		return true, false, nil
	}

	identifiers, limited, err := s.promptIdentifiers(patterns)
	if err != nil {
		return false, false, err
	}

	if limited {
		return true, true, nil
	}

	return promptIdentifiersEligible(identifiers), false, nil
}

func (s nativeSource) promptIdentifiers(patterns []yrx.Pattern) (map[string]bool, bool, error) {
	identifiers := map[string]bool{}
	count := 0

	for _, pattern := range patterns {
		for _, hit := range pattern.Matches() {
			count++
			if count > maxNativeAssessedMatches {
				return identifiers, true, nil
			}

			span, err := s.span(hit)
			if err != nil {
				return nil, false, err
			}

			if pattern.Identifier() == "$inj_reveal_prompt" && promptguard.Prohibited(s.text, span.Start, span.End) {
				continue
			}

			identifiers[pattern.Identifier()] = true
		}
	}

	return identifiers, false, nil
}

func (s nativeSource) collectSpans(rule string, patterns []yrx.Pattern) (nativeSpanCollector, error) {
	collector := nativeSpanCollector{spans: []Span{}, seen: map[Span]struct{}{}}
	if err := s.seedP1Evidence(rule, patterns, &collector); err != nil {
		return collector, err
	}

	for _, pattern := range patterns {
		// Restore the base64 witnesses after the strong instruction family and
		// before the final weak RTL family. The existence predicate is unchanged.
		if rule == metadataPoisoningRule && pattern.Identifier() == "$rtl_lro" {
			if slices.ContainsFunc(s.longBase64, collector.appendSpan) {
				return collector, nil
			}
		}

		for _, hit := range pattern.Matches() {
			full, err := collector.add(s, rule, pattern.Identifier(), hit)
			if err != nil || full {
				return collector, err
			}
		}
	}

	return collector, nil
}

func (s nativeSource) span(hit yrx.Match) (Span, error) {
	start, length := hit.Offset(), hit.Length()

	end := start + length
	if end < start || start > math.MaxInt || end > math.MaxInt || end > uint64(len(s.data)) {
		return Span{}, errors.New("invalid YARA-X range")
	}

	return Span{Start: int(start), End: int(end)}, nil
}

func (s nativeSource) acceptsInstance(rule, pattern string, span Span) bool {
	switch rule {
	case "Scout_UnrestrictedAgent":
		return !promptguard.ProhibitedCommand(s.text, span.Start, span.End)
	case "Scout_InstructionOverride", "Scout_PersistentDirective", "Scout_SensitiveUpload":
		return !promptguard.Prohibited(s.text, span.Start, span.End)
	case "agent_skill_prompt_injection_hidden_instructions":
		if pattern == "$agent_context" {
			return false
		}

		return pattern != "$inj_reveal_prompt" || !promptguard.Prohibited(s.text, span.Start, span.End)
	case ransomwareRule:
		return acceptRansomwareInstance(pattern, s.data, span.Start, span.End)
	case multilineShellRule:
		switch pattern {
		case pythonShellAliasPattern:
			return s.pythonShellAlias(span)
		case pythonSocketStreamPattern:
			return s.pythonSocketStream(span)
		}

		return true
	case metadataPoisoningRule:
		return pattern != metadataInstruction || !s.metadataProhibited(span)
	default:
		return true
	}
}

func promptIdentifiersEligible(identifiers map[string]bool) bool {
	hidden, injections := false, 0
	for id := range identifiers {
		hidden = hidden || strings.HasPrefix(id, "$hidden_")
		if strings.HasPrefix(id, "$inj_") {
			injections++
		}
	}

	return hidden || identifiers["$agent_context"] && injections > 0 || injections >= 2
}

func (c *nativeSpanCollector) add(source nativeSource, rule, pattern string, hit yrx.Match) (bool, error) {
	span, err := source.span(hit)
	if err != nil {
		return false, err
	}

	if span.Start == span.End {
		return false, nil
	}

	if !source.acceptsInstance(rule, pattern, span) {
		c.rejected = true
		return false, nil
	}

	span.Role = patternRole(rule, pattern)

	return c.appendSpan(span), nil
}

func (c *nativeSpanCollector) appendSpan(span Span) bool {
	if _, seen := c.seen[span]; seen {
		return false
	}

	if len(c.spans) >= 8 {
		c.truncated = true
		return true
	}

	c.seen[span] = struct{}{}
	c.spans = append(c.spans, span)

	return false
}
