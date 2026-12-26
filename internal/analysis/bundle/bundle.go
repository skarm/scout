// Package bundle inspects bounded relationships across captured local source files.
package bundle

import (
	"context"
	"errors"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/environment"
	"github.com/skarm/scout/internal/analysis/rendertext"
	"github.com/skarm/scout/internal/analysis/tsconfig"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/report"
)

const (
	categoryNetworkScope          = "network-scope"
	categoryCrossFileFlow         = "cross-file-flow"
	categoryCapabilityCombination = "capability-combination"
)

const (
	maxBundleOperations = 100000
	maxBundleBindings   = 1024
)

type (
	analyzer = check.Analyzer
	match    = check.Match
	result   = check.Result
)

type bundleCheck struct {
	id          string
	facts       map[string]result
	fileGaps    map[string]error
	flowLimited bool
	err         error
}
type bundleScope struct {
	file, ns, root string
	hosts          map[string]struct{}
}
type bundleAnalysis struct {
	regexChanged      bool
	python            *PythonEffects
	forwardDepth      int
	projects          *tsconfig.Index
	ctx               context.Context
	docs              map[string]document.File
	addresses         map[string]document.Address
	filesByAddress    map[document.Address]string
	localLookups      int
	scopes            []bundleScope
	programs          map[string]*bundleProgram
	embedded          []*bundleProgram
	defaultResolver   *bundleResolver
	results           map[string]map[string]result
	limit, operations int
	err               error
	gap               error
	globalWriteStop   bool
	handler           *exceptionHandler
	pendingEndpoints  map[endpointContext]bool
	callers           []*bundleNode
	pythonCaller      *report.SourceRef
	standalone        bool
	paths             map[callPath]int
	recursion         []callFrame
	requests          *requestBranch
	summaries         map[*bundleFunction]bundleValue
	observerErr       error
	active            map[*bundleFunction]struct{}
	endpoints         map[string][]bundleEndpoint
	secrets           map[string][]report.SourceRef
	surface           *environment.Surface
	surfaceSeen       map[environment.SurfaceFact]struct{}
	intents           map[string]*skillIntent
	intentGaps        map[string]error
}
type bundleEndpoint struct {
	value string
	ref   report.SourceRef
}

func Rules() []analyzer {
	out := make([]analyzer, 0, 10)
	for _, id := range []string{ruleNET001, ruleSC004, ruleCrossFile, ruleTC001, ruleTC002, ruleDNS001, ruleIntentNetwork, ruleIntentFile, ruleIntentSecret, ruleIntentExec} {
		out = append(out, bundleCheck{id: id})
	}

	return out
}

func (a bundleCheck) Rule() report.Rule {
	if rule, ok := intentRule(a.id); ok {
		return rule
	}

	title, category := "", ""

	switch a.id {
	case ruleNET001:
		title, category = "Network destination is absent from visible skill declarations", categoryNetworkScope
	case ruleSC004:
		title, category = "Installation declares an automatic code entry point", report.CategorySupplyChain
	case ruleCrossFile:
		title, category = "Sensitive or downloaded data reaches a sink across local files", categoryCrossFileFlow
	case ruleTC001:
		title, category = "Captured tools share a colliding identifier", report.CategoryToolPoisoning
	case ruleTC002:
		title, category = "Skill combines sensitive-data access and outbound network capabilities", categoryCapabilityCombination
	case ruleDNS001:
		title, category = "Sensitive data reaches a DNS query name", report.CategoryCredentialEgress
	}

	severity := report.Medium
	version := "2"

	if a.id == ruleCrossFile {
		severity = report.High
		version = "10"
	}

	if a.id == ruleDNS001 {
		severity = report.High
		version = "7"
	}

	if a.id == ruleNET001 {
		version = "7"
	}

	if a.id == ruleTC002 {
		version = "8"
	}

	return report.Rule{
		ID:          a.id,
		Version:     version,
		Title:       title,
		Description: title,
		Severity:    severity,
		Category:    category,
		Method:      "bounded-captured-bundle-analysis",
		Limitation:  "Offline, same captured namespace; nearest SKILL scope controls declarations and capability aggregation, not explicit local call flows. Selected literal HTTP endpoints, DNS query names, installation declarations and Go/JS/TS/Python local imports/functions plus bounded shell DNS commands only; syntactic API candidates, no type checking, dependency resolution or proof of execution. Selected provider-token literals share signature grammars and filters and retain original source evidence; literal classification consumes the shared quota. Markdown fences have isolated state and do not join Go source packages; explicit captured local imports may reach source-file modules. Resolver calls may use caches or local host files; transmission, valid DNS encoding and runtime success are unverified. Unresolved dynamic network destinations and exhausted budgets remain incomplete. Declared hosts confer no trust and suppress no other rules. Capability combinations and tool collisions require review; they are not proven flows.",
	}
}

func (a bundleCheck) AppliesTo(d document.File) bool {
	_, ok := a.facts[d.Artifact().Metadata().Path]
	return ok || a.err != nil || a.flowLimited
}

func (a bundleCheck) Find(ctx context.Context, d document.File, budget int) (result, error) {
	out := a.facts[d.Artifact().Metadata().Path]

	out.BundleLimited = a.flowLimited
	if len(out.Matches) > budget {
		out.Matches = out.Matches[:max(0, budget)]
		out.Truncated = true
	}
	// Consumers receive independent results from the immutable bound facts.
	out.Matches = slices.Clone(out.Matches)
	for i := range out.Matches {
		m := &out.Matches[i]
		m.Trace = slices.Clone(m.Trace)
		m.Related = slices.Clone(m.Related)
		m.ContextSignals = slices.Clone(m.ContextSignals)
	}

	// Keep a standalone operation limit distinguishable from a mixed failure.
	if gap, cancelled := a.fileGaps[d.Artifact().Metadata().Path], ctx.Err(); gap != nil || cancelled != nil {
		return out, errors.Join(a.err, gap, cancelled)
	}

	return out, a.err
}

func Consumers(checks []analyzer) int {
	count := 0

	for _, a := range checks {
		if _, ok := a.(bundleCheck); ok {
			count++
		}
	}

	return count
}

// Bind owns one quota-charged prepass. Its observations are immutable
// before parallel checks start, and never persist in a Scanner across runs.
func Bind(ctx context.Context, checks []analyzer, docs []document.File, extraction report.ExtractionReport, limit int, effects ...*PythonEffects) []analyzer {
	return bind(ctx, checks, docs, extraction, limit, nil, effects...)
}

func bind(ctx context.Context, checks []analyzer, docs []document.File, extraction report.ExtractionReport, limit int, surface *environment.Surface, effects ...*PythonEffects) []analyzer {
	if Consumers(checks) == 0 && surface == nil {
		if len(effects) > 0 && effects[0] != nil {
			effects[0].disabled = true
		}

		return checks
	}

	b := &bundleAnalysis{
		ctx:       ctx,
		docs:      map[string]document.File{},
		addresses: document.CapturedAddresses(docs, extraction),
		programs:  map[string]*bundleProgram{},
		results:   map[string]map[string]result{},
		limit:     limit,
		active:    map[*bundleFunction]struct{}{},
		endpoints: map[string][]bundleEndpoint{},
		secrets:   map[string][]report.SourceRef{},
		surface:   surface,
	}

	if len(effects) > 0 {
		b.python = effects[0]
	}

	for _, a := range checks {
		if a, ok := a.(bundleCheck); ok {
			b.results[a.id] = map[string]result{}
		}
	}

	for _, d := range docs {
		b.docs[d.Artifact().Metadata().Path] = d
	}

	b.python.indexArchives(b, extraction)
	b.projects = tsconfig.Build(ctx, docs, b.addresses, nil)
	b.discover(docs)
	b.indexIntents()

	if surface != nil {
		b.surfaceSkills(docs)
	}

	for _, d := range docs {
		if !b.step() {
			break
		}

		b.installHooks(d)
		b.toolCollisions(d)
		b.buildPrograms(d)
		b.shellEndpoints(d)
		b.sqlEndpoints(d)
	}

	for _, d := range docs {
		if !b.step() {
			break
		}

		name := d.Artifact().Metadata().Path
		if p := b.programs[name]; p != nil {
			b.inspectProgram(p)
		}
	}

	for _, p := range b.embedded {
		if !b.beginEmbedded() {
			break
		}

		b.inspectProgram(p)
	}

	for _, resolved := range b.pendingEndpoints {
		if !resolved {
			b.gap = errors.New("no resolved caller for parameterized destination")
		}
	}

	b.finishScopes()

	if surface != nil {
		surface.Complete = b.observerErr == nil && b.err == nil && b.gap == nil && !surface.Limited && ctx.Err() == nil
	}

	return b.bindChecks(checks)
}

func (b *bundleAnalysis) bindChecks(checks []analyzer) []analyzer {
	err, limited := b.err, b.gap != nil
	// A namespace write ends this flow pass deliberately. Preserve independent observer errors.
	if b.globalWriteStop && b.ctx.Err() == nil {
		err, limited = nil, true
	}

	if b.observerErr != nil {
		err = errors.Join(err, b.observerErr)
	}

	out := append([]analyzer(nil), checks...)
	for i, a := range out {
		c, ok := a.(bundleCheck)
		if !ok {
			continue
		}

		c.facts, c.err, c.flowLimited = b.results[c.id], err, limited
		if _, intent := intentRule(c.id); intent {
			c.fileGaps = b.intentGaps
		}

		out[i] = c
	}

	return out
}

// Fences are independent entry points. Re-evaluate explicitly imported source
// modules under fresh runtime state, while retaining the shared quota and facts.
func (b *bundleAnalysis) beginEmbedded() bool {
	if b.globalWriteStop {
		b.gap = errors.Join(b.gap, b.err)
		b.err, b.globalWriteStop = nil, false
	}

	if !b.step() {
		return false
	}

	b.defaultResolver = nil
	b.summaries = nil

	for _, p := range b.programs {
		if !b.step() {
			return false
		}

		p.globals = nil
		p.initialized, p.initializing, p.failed = false, false, false
	}

	return true
}

func (b *bundleAnalysis) step() bool { return b.spend(1) }

func (b *bundleAnalysis) spend(units int) bool {
	if !b.stateReady() {
		return false
	}

	limit := maxBundleOperations
	if len(b.results) > 1 {
		limit *= len(b.results)
	}

	if units < 0 || units > limit-b.operations {
		b.err = errors.New("captured bundle analysis budget exceeded")
		return false
	}

	if err := check.Consume(b.ctx, uint64(units)); err != nil {
		b.err = err
		return false
	}

	b.operations += units

	return true
}

func (b *bundleAnalysis) emit(id string, ref report.SourceRef, related ...report.SourceRef) {
	b.emitSeverity(id, ref, "", related...)
}

func (b *bundleAnalysis) emitSeverity(id string, ref report.SourceRef, severity report.Severity, related ...report.SourceRef) {
	b.emitObservation(id, ref, severity, nil, related...)
}

func (b *bundleAnalysis) emitObservation(id string, ref report.SourceRef, severity report.Severity, signals []string, related ...report.SourceRef) {
	facts := b.results[id]
	if facts == nil {
		return
	}

	out := facts[ref.Path]
	for _, m := range out.Matches {
		if m.Start == ref.ByteStart && m.End == ref.ByteEnd {
			return
		}
	}

	if len(out.Matches) >= b.limit {
		out.Truncated = true
	} else {
		m := match{Start: ref.ByteStart, End: ref.ByteEnd, Severity: severity, ContextSignals: signals}
		for _, r := range related {
			if r.Path != "" && r != ref {
				m.Related = append(m.Related, r)
				if len(m.Related) == 8 {
					break
				}
			}
		}

		out.Matches = append(out.Matches, m)
	}

	facts[ref.Path] = out
}

func (b *bundleAnalysis) reference(file string, start, end int) report.SourceRef {
	d, ok := b.docs[file]
	if !ok || start < 0 || end <= start || end > len(d.Artifact().Content()) {
		b.err = errors.New("bundle source mapping failed")
		return report.SourceRef{}
	}

	meta := d.Artifact().Metadata()

	return report.SourceRef{
		Path:       file,
		SHA256:     meta.SHA256,
		ByteStart:  start,
		ByteEnd:    end,
		SpanSHA256: artifact.Hash([]byte(d.Artifact().Content()[start:end])),
	}
}

// Whole-file references provide optional supporting evidence. An empty file
// has no byte span and does not invalidate the primary observation.
func (b *bundleAnalysis) wholeFileReference(file string) report.SourceRef {
	size := len(b.docs[file].Artifact().Content())
	if size == 0 {
		return report.SourceRef{}
	}

	return b.reference(file, 0, size)
}

func (b *bundleAnalysis) discover(docs []document.File) {
	for _, d := range docs {
		if !b.step() {
			return
		}

		name := d.Artifact().Metadata().Path

		addr, ok := b.addresses[name]
		if !ok || !strings.EqualFold(path.Base(addr.Name), artifact.SkillManifest) {
			continue
		}

		visible, err := rendertext.Visible(b.ctx, d.Artifact().Content())
		if err != nil {
			b.err = err
			return
		}

		hosts := map[string]struct{}{}

		for _, raw := range bundleURLs.FindAllString(visible, -1) {
			if host := canonicalHost(raw); host != "" {
				hosts[host] = struct{}{}
			}
		}

		b.scopes = append(b.scopes, bundleScope{file: name, ns: addr.Namespace, root: path.Dir(addr.Name), hosts: hosts})
	}

	sort.SliceStable(b.scopes, func(i, j int) bool { return scopeDepth(b.scopes[i].root) > scopeDepth(b.scopes[j].root) })
}

func scopeDepth(root string) int {
	if root == "." {
		return 0
	}

	return strings.Count(root, "/") + 1
}

func (b *bundleAnalysis) scope(file string) *bundleScope {
	addr, ok := b.addresses[file]
	if !ok {
		return nil
	}

	for i := range b.scopes {
		s := &b.scopes[i]
		if s.ns == addr.Namespace && (s.root == "." || addr.Name == s.root || strings.HasPrefix(addr.Name, s.root+"/")) {
			return s
		}
	}

	return nil
}

func (b *bundleAnalysis) sameScope(a, c string) bool {
	x, y := b.scope(a), b.scope(c)
	if x != nil || y != nil {
		return x != nil && y != nil && x.file == y.file
	}

	xa, xok := b.addresses[a]
	ya, yok := b.addresses[c]

	return xok && yok && xa.Namespace == ya.Namespace
}

func (b *bundleAnalysis) endpoint(file, value string, ref report.SourceRef) {
	s := b.scope(file)
	if s == nil && b.surface == nil {
		return
	}

	host := canonicalHost(value)

	destination := ""
	if b.surface != nil && b.surface.IncludeCapabilityDetails {
		destination = canonicalDNSName(host)
	}

	b.surfaceFact(report.CapabilityNetwork, destination, file, ref)

	if s == nil {
		return
	}

	if host == "" {
		b.gap = errors.New("dynamic network destination is unresolved")
		return
	}

	b.endpoints[s.file] = append(b.endpoints[s.file], bundleEndpoint{value: value, ref: ref})
	if _, declared := s.hosts[host]; !declared {
		b.emit(ruleNET001, ref, b.wholeFileReference(s.file))
	}
}

func (b *bundleAnalysis) secret(file string, ref report.SourceRef) {
	b.surfaceFact(report.CapabilitySensitiveRead, "", file, ref)
	b.compareIntent(ruleIntentSecret, ref)

	if s := b.scope(file); s != nil {
		b.secrets[s.file] = append(b.secrets[s.file], ref)
	}
}

func (b *bundleAnalysis) finishScopes() {
	for _, s := range b.scopes {
		if len(b.secrets[s.file]) > 0 && len(b.endpoints[s.file]) > 0 {
			b.emit(ruleTC002, b.endpoints[s.file][0].ref, b.secrets[s.file][0])
		}
	}
}
