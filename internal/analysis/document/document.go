// Package document prepares bounded, source-mapped analysis units. CommonMark
// containers retain physical source coordinates; unsupported code languages,
// HTML semantics and frontmatter remain explicit coverage gaps.
package document

import (
	"context"
	"go/ast"
	"go/token"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/analysis/securitytext"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/filetype"
	"github.com/skarm/scout/internal/syntax/gobind"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/markdown"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/internal/textmatch"
	"github.com/skarm/scout/report"
)

const (
	MaxRegions        = 512
	MaxUnitBytes      = parse.MaxUnitBytes
	MaxScanBytes      = parse.MaxScanBytes
	MaxSourceSegments = 8192
)

const (
	codePreparationCancelled    = "preparation_cancelled"
	messageAnalysisUnitLimit    = "Analysis unit budget exhausted; remaining units are unverified."
	messagePreparationCancelled = "Document preparation was cancelled."
	messageSourceMapError       = "Source mapping could not be constructed."
)

const statusUnavailable = "unavailable"

//nolint:gochecknoglobals // Read-only parser failure classifications shared by document preparation.
var parserFailureStatus = map[string]string{
	parse.CodeUnsupportedSyntax:  "unsupported_syntax",
	parse.CodeBackendUnavailable: statusUnavailable,
	parse.CodeLimit:              report.UnitBudgetExceeded,
}

type region struct {
	Kind     string
	Language string // normalized allowlisted label; never untrusted metadata
	Span     source.Span
}

// GoUnit contains a tree and token set owned by the preparation stage. Trusted
// analyzers must not mutate them. They never invoke a compiler or importer.
type GoUnit struct {
	View     source.View
	Tree     *ast.File
	Tokens   *token.FileSet
	Bindings gobind.Bindings
}

// Unit is language-neutral. Unsupported units are retained, rather than being
// silently discarded. A parser tree is private to its matching trusted backend.
type Unit struct {
	Language, Origin, ParserID, ParserVersion, Status string
	Span                                              source.Span
	View                                              source.View
	Tree                                              any
	HookSource                                        bool
	HookCommandText                                   bool
	// HookDecoder marks a closed wrapper whose decoded script follows as a separate unit.
	HookDecoder           bool
	failureCategory       string
	preparationDiagnostic report.Diagnostic
}

// ConfigScope is a non-authoritative structural role attached by harness discovery.
// It grants no exemptions, does not imply activation and always uses physical bytes.
type ConfigScope struct {
	Role string
	Host string
	Span source.Span
}

type workflowAnnotations struct {
	fences  []WorkflowFence
	partial bool
}

// WorkflowFence identifies a physical shell example and its opening line.
type WorkflowFence struct {
	Span, Opening source.Span
	Unclosed      bool
}

type File struct {
	markdownContexts     []markdown.Context
	workflow             *workflowAnnotations
	foldedPattern        string
	grams                *textmatch.Grams
	isASCII              bool
	securityViews        []SecurityView
	configScopes         []ConfigScope
	file                 artifact.File
	index                source.Index
	regions              []region
	units                []Unit
	classification       filetype.Description
	registry             parse.Registry
	diagnostics          []report.Diagnostic
	budget               *parseBudget
	hostConfigName       string
	derived              []derivedConfig
	derivedReady         bool
	derivedGap           bool
	shellReady           bool
	shellGap             bool
	shellUnits           []Unit
	shellExecutions      []GeneratedShellExecution
	shellExecutionLimit  bool
	tracedShellCommands  []TracedShellCommand
	hookShell            []hookShellContext
	hookShellReady       bool
	geminiHookShellReady bool
}

// filePreparation confines mutation to the preparation phase; File values remain snapshots.
type filePreparation File

type parseBudget struct {
	repository    bool
	consumed      map[string]int
	securityBytes int
	markdownBytes int
	host          string
}

type line struct{ start, end, next int }

type frontmatterEnvelope struct {
	span, body source.Span
	closed     bool
}

// PrepareAll enforces an additional aggregate per-backend parser budget per scan, not
// merely a per-file limit. It shares no cache or mutable state between scans.
func PrepareAll(ctx context.Context, files []artifact.File) []File {
	return PrepareAllWithRegistry(ctx, files, parse.Defaults())
}

// PrepareAllWithRegistry allows future languages without language switches in
// the preparation engine. A registered parser does not imply semantic coverage.
func PrepareAllWithRegistry(ctx context.Context, files []artifact.File, registry parse.Registry) []File {
	return PrepareAllForHarness(ctx, files, registry, "", report.ExtractionReport{})
}

// PrepareAllForHarness also selects physical file dialects that require a host hint.
func PrepareAllForHarness(ctx context.Context, files []artifact.File, registry parse.Registry, host string, extraction report.ExtractionReport) []File {
	budget := parseBudget{consumed: make(map[string]int), host: host}
	memberNames := make(map[string]string)

	for _, object := range extraction.Objects {
		if object.Role == report.DerivedRoleArchiveMember {
			memberNames[object.File.Path] = object.MemberName
		}
	}

	documents := make([]File, len(files))
	for i, file := range files {
		documents[i] = prepare(ctx, file, &budget, registry, memberNames[file.Metadata().Path])
	}

	return documents
}

// Prepare retains the raw file even if parsing fails: literal checks must still
// run. Diagnostics contain neither parser errors nor source excerpts.
func Prepare(ctx context.Context, file artifact.File) (out File) {
	return prepare(ctx, file, &parseBudget{consumed: make(map[string]int)}, parse.Defaults(), "")
}

// ForkPreparation gives a follow-on preparation pass its own documents and
// parser counters while retaining the limits already consumed by each input.
func ForkPreparation(files []File) []File {
	out := slices.Clone(files)
	budgets := make(map[*parseBudget]*parseBudget)

	for i := range out {
		original := out[i].budget
		if original == nil {
			continue
		}

		budget := budgets[original]
		if budget == nil {
			cloned := *original
			cloned.consumed = maps.Clone(original.consumed)
			budget = &cloned
			budgets[original] = budget
		}

		out[i].budget = budget
	}

	return out
}

func (f File) WithConfigScopes(scopes []ConfigScope) File {
	f.configScopes = append([]ConfigScope(nil), scopes...)
	return f
}

// MarkdownContexts returns CommonMark blocks in source order. Container
// ranges may enclose other blocks. Offsets refer to the captured file.
func (f File) MarkdownContexts() []markdown.Context { return slices.Clone(f.markdownContexts) }

func (f File) ConfigScopes() []ConfigScope { return append([]ConfigScope(nil), f.configScopes...) }

func (f File) Artifact() artifact.File { return f.file }

// PatternGrams returns the optional immutable index of the folded content.
func (f File) PatternGrams() *textmatch.Grams { return f.grams }

// FoldedPattern is prepared once and shared by concurrent read-only checks.
func (f File) FoldedPattern() (string, bool) { return f.foldedPattern, f.isASCII }

// HasAdditionalViews reports whether checks have prepared units or reconstructed
// security text to inspect beyond the original bytes.
func (f File) HasAdditionalViews() bool { return len(f.units) > 0 || len(f.securityViews) > 0 }

// SecurityView shares the search text across checks, preserving original
// coordinates in View. Only View may be used for evidence.
type SecurityView struct {
	source.View
	Folded string
	// Grams is the optional read-only index of Folded.
	Grams *textmatch.Grams
	ASCII bool
}

func (f File) SecurityViews() []SecurityView { return slices.Clone(f.securityViews) }
func (f File) Index() source.Index           { return f.index }
func (f File) Regions() []region             { return append([]region(nil), f.regions...) }

// Workflows yields physical shell fences found during document preparation.
func (f File) Workflows() []WorkflowFence {
	if f.workflow == nil {
		return nil
	}

	return slices.Clone(f.workflow.fences)
}

func (f File) HasWorkflowFences() bool { return f.workflow != nil && len(f.workflow.fences) != 0 }

func (f File) WorkflowPartial() bool { return f.workflow != nil && f.workflow.partial }

// UnitAt finds a prepared source unit without copying unrelated units.
func (f File) UnitAt(lang, origin string, span source.Span) (Unit, bool) {
	for _, unit := range f.units {
		if unit.Language == lang && unit.Origin == origin && (origin == "file" || unit.Span == span) {
			return unit, true
		}
	}

	return Unit{}, false
}

func (f File) Units() []Unit { return append([]Unit(nil), f.units...) }
func (f File) Classification() filetype.Description {
	d := f.classification
	d.Languages = append([]language.Hint(nil), d.Languages...)

	return d
}

func (f File) GoUnits() []GoUnit {
	var units []GoUnit
	for _, u := range f.units {
		if tree, ok := u.Tree.(parse.GoTree); ok {
			units = append(units, GoUnit{View: u.View, Tree: tree.Tree, Tokens: tree.Tokens, Bindings: tree.Bindings})
		}
	}

	return units
}

// HasParsedUnits is language neutral. A backend result does not establish
// semantic completeness; unit statuses and diagnostics remain authoritative.
func (f File) HasParsedUnits() bool {
	for _, u := range f.units {
		if u.ParserID != "" && u.Tree != nil {
			return true
		}
	}

	return false
}

func (f File) HasGo() bool {
	for _, u := range f.units {
		if _, ok := u.Tree.(parse.GoTree); ok {
			return true
		}
	}

	return false
}

func (f File) Diagnostics() []report.Diagnostic {
	return append([]report.Diagnostic(nil), f.diagnostics...)
}

func (f File) Context(s source.Span) (kind, lang string) {
	for _, u := range slices.Backward(f.units) {
		if u.Origin != OriginGeneratedShell && u.Origin != OriginHookInlineRuntime {
			break
		}

		if s.Start >= u.Span.Start && s.End <= u.Span.End && u.View.ContainsMappedEndpoints(s) {
			return u.Origin, u.Language
		}
	}

	if f.HookEvent(s) != "" {
		return OriginHookShell, language.Shell
	}

	var fileLanguage string

	for _, u := range f.units {
		if u.Origin != "file" || s.Start < u.Span.Start || s.End > u.Span.End {
			continue
		}

		if u.HookSource {
			return "source-file", u.Language
		}

		if fileLanguage == "" {
			fileLanguage = u.Language
		}
	}

	for _, r := range f.regions {
		if s.Start >= r.Span.Start && s.End <= r.Span.End {
			// Indentation alone is common in ordinary source files. Keep
			// explicit fences and independently identified embedded code.
			if fileLanguage != "" && r.Kind == markdown.IndentedCode && r.Language == language.Unknown {
				break
			}

			return r.Kind, r.Language
		}
	}

	if fileLanguage != "" {
		return "source-file", fileLanguage
	}

	return "", ""
}

func (f *filePreparation) issue(code, message string) {
	// One diagnostic of a given kind per file bounds large malformed documents.
	for _, d := range f.diagnostics {
		if d.Code == code {
			return
		}
	}

	f.diagnostics = append(f.diagnostics, report.Diagnostic{
		Code:         code,
		Path:         f.file.Metadata().Path,
		Message:      message,
		AffectsScope: true,
	})
}

// advisory records a declared analysis boundary, not an unfinished selected task.
func (f *filePreparation) advisory(code, message string) {
	for _, d := range f.diagnostics {
		if d.Code == code {
			return
		}
	}

	f.diagnostics = append(f.diagnostics, report.Diagnostic{Code: code, Path: f.file.Metadata().Path, Message: message})
}

func (f *filePreparation) region(r region) bool {
	if len(f.regions) >= MaxRegions {
		f.issue("document_region_limit", "Document region budget exhausted; remaining structure is unknown.")
		return false
	}

	f.regions = append(f.regions, r)

	return true
}

func (f *filePreparation) addUnit(ctx context.Context, lang, origin string, span source.Span, v source.View) {
	if len(f.units)+len(f.shellUnits) >= MaxRegions {
		f.issue(report.GapAnalysisUnitLimit, messageAnalysisUnitLimit)
		return
	}

	unit := f.parseUnit(ctx, lang, origin, span, v)
	if lang == language.Go && origin == markdown.FencedCode && unit.Status == report.UnitParseError {
		unit = f.goFragment(ctx, unit)
	}

	if lang == language.Shell && origin == markdown.FencedCode && unit.Status == report.UnitParseError {
		if mapped, ok := shellExample(v); ok {
			retry := f.parseUnit(ctx, lang, origin, span, mapped)
			if retry.Status == report.UnitParsedLimited {
				unit = retry
			}
		}
	}

	f.publishUnit(ctx, unit)
}

// Parser admission belongs to the preparation owner. Ordinary, derived and
// candidate units all spend the same backend byte quota before a parser runs.
func (f *filePreparation) admitUnit(ctx context.Context, descriptor parse.Descriptor, unit *Unit) bool {
	unit.ParserID, unit.ParserVersion, unit.Status = descriptor.ID, descriptor.Version, report.OutcomeNotRun

	if ctx.Err() != nil {
		return false
	}

	bytes := len(unit.View.Text())
	if bytes > descriptor.UnitBytes {
		unit.Status = report.UnitBudgetExceeded
		unit.preparationDiagnostic = report.Diagnostic{
			Code:    unit.Language + "_source_limit",
			Message: "Analysis unit exceeds the parser byte budget.",
		}

		return false
	}

	if bytes > descriptor.ScanBytes-f.budget.consumed[descriptor.ID] {
		unit.Status = report.UnitBudgetExceeded
		unit.preparationDiagnostic = report.Diagnostic{
			Code:    unit.Language + "_scan_budget",
			Message: "Aggregate parser byte budget exhausted; this unit was not parsed.",
		}

		return false
	}

	f.budget.consumed[descriptor.ID] += bytes

	return true
}

func (f *filePreparation) parseUnit(ctx context.Context, lang, origin string, span source.Span, view source.View) Unit {
	unit := Unit{Language: lang, Origin: origin, Span: span, View: view, Status: report.OutcomeUnsupported}

	backend, supported := f.unitBackend(lang, origin)
	if !supported {
		return unit
	}

	return f.parseWith(ctx, unit, backend)
}

func (f *filePreparation) unitBackend(lang, origin string) (parse.Backend, bool) {
	backend, supported := f.registry.Lookup(lang)
	if lang == language.YAML && (origin == "file" && f.cordisFile() || origin == "frontmatter" && f.deepSeekSkillFrontmatter()) {
		return parse.CordisYAML(), true
	}

	if origin != "file" {
		return backend, supported
	}

	if !supported && lang == language.TOML {
		_, grok := artifact.GrokTOMLRoot(f.hostConfigName, f.budget.host)

		_, kimi := artifact.KimiTOMLRoot(f.hostConfigName, f.budget.host)

		_, codex := artifact.CodexTOMLRoot(f.hostConfigName, f.budget.host)
		if grok || kimi || codex {
			backend, supported = parse.NativeTOML(), true
		}
	}

	if lang == language.JSON {
		name := f.file.BaseName()
		switch {
		case artifact.TypeScriptConfig(name) || f.budget.repository && artifact.RepositoryJSONC(f.hostConfigName):
			backend = parse.WithJSONComments(backend, true)
		case artifact.JSON5ConfigName(name):
			backend = parse.WithJSON5(backend)
		case strings.EqualFold(path.Ext(name), ".jsonc"):
			backend = parse.WithJSONComments(backend, true)
		case f.qwenJSONWithComments():
			backend = parse.WithJSONCommentsAndBOM(backend)
		case language.JSONDependencyManifest(name):
			backend = parse.WithStrictJSONBOM(backend)
		default:
			if _, gemini := artifact.GeminiSettingsRoot(f.hostConfigName, f.budget.host); gemini {
				backend = parse.WithJSONComments(backend, false)
			}
		}
	}

	return backend, supported
}

func (f *filePreparation) qwenJSONWithComments() bool {
	name, host := f.hostConfigName, f.budget.host
	_, settings := artifact.QwenSettingsRoot(name, host)

	return settings || host == report.HostQwenCode && path.Base(name) == artifact.MCPConfig
}

func (f *filePreparation) parseWith(ctx context.Context, unit Unit, backend parse.Backend) (result Unit) {
	defer func() {
		if recover() != nil {
			result = unit
			result.Status = report.OutcomeFailed
			result.preparationDiagnostic = report.Diagnostic{
				Code:    "parser_panic",
				Message: "Document preparation failed; raw-text checks remain available.",
			}
		}
	}()

	if !f.admitUnit(ctx, backend.Descriptor(), &unit) {
		return unit
	}

	unit.Status = "parsing"
	tree, err := backend.Parse(ctx, unit.View)

	unit.Tree, unit.Status = tree, report.UnitParsedLimited
	if identity, ok := tree.(interface{ RuntimeIdentity() string }); ok && identity.RuntimeIdentity() != "" {
		unit.ParserVersion += ":" + identity.RuntimeIdentity()
	}

	if err != nil {
		unit.failureCategory = parse.FailureCategory(err)

		unit.Status = parserFailureStatus[unit.failureCategory]
		if unit.Status == "" {
			unit.Status = report.UnitParseError
		}
	}

	return unit
}

func (f *filePreparation) publishUnit(ctx context.Context, unit Unit) {
	f.units = append(f.units, unit)
	if diagnostic := unit.preparationDiagnostic; diagnostic.Code != "" {
		f.issue(diagnostic.Code, diagnostic.Message)
	}

	if unit.ParserID == "" {
		code := "structural_analysis_unavailable"
		if unit.Origin != "file" {
			code = "embedded_language_unsupported"
		}

		f.issue(code, "No parser is installed for an analysis unit; raw checks still run and its semantics remain unverified.")

		return
	}

	f.advisory(unit.Language+"_semantics_limited", "A syntax parser and selected rules do not establish complete behavior, variable flow or cross-file semantics.")

	if category := unit.failureCategory; category != "" {
		f.issue(unit.Language+"_"+category, "Syntax was not fully parsed; preceding usable syntax is still checked and unparsed content remains unverified.")
	}

	if unit.Language == language.TOML {
		f.issue("toml_coarse_evidence", "The trusted TOML parser supplies values without token positions; evidence covers the complete unit, not invented per-field locations.")
	}

	if ctx.Err() != nil {
		f.issue(codePreparationCancelled, messagePreparationCancelled)
	}
}

func (f *filePreparation) markdown(ctx context.Context) {
	text := f.file.Content()

	at, proceed := f.markdownFrontmatter(ctx, text, markdownStart(text))
	if !proceed {
		if f.physicalSkill() {
			f.workflow = &workflowAnnotations{partial: true}
		}

		return
	}

	f.markdownBody(ctx, text, at)
}

func markdownStart(text string) int {
	if strings.HasPrefix(text, "\ufeff") {
		return len("\ufeff")
	}

	return 0
}

func startsWithFrontmatter(text string, at int) bool {
	if at >= len(text) {
		return false
	}

	line := nextLine(text, at)

	return text[line.start:line.end] == "---"
}

// MarkdownBodyStart returns the original byte offset after the BOM and optional
// frontmatter. An unterminated envelope consumes the remainder of the source.
// The boolean is false if cancellation stopped the envelope scan.
func MarkdownBodyStart(ctx context.Context, text string) (int, bool) {
	at := markdownStart(text)
	if !startsWithFrontmatter(text, at) {
		return at, true
	}

	envelope, complete := readFrontmatter(ctx, text, at)

	return envelope.span.End, complete
}

func readFrontmatter(ctx context.Context, text string, at int) (frontmatterEnvelope, bool) {
	first := nextLine(text, at)

	envelope := frontmatterEnvelope{
		span: source.Span{Start: at, End: len(text)},
		body: source.Span{
			Start: first.next,
			End:   len(text),
		},
	}
	for at = first.next; at < len(text); {
		if ctx.Err() != nil {
			return envelope, false
		}

		line := nextLine(text, at)

		at = line.next
		if text[line.start:line.end] == "---" || text[line.start:line.end] == "..." {
			envelope.span.End, envelope.body.End, envelope.closed = at, line.start, true
			break
		}
	}

	return envelope, true
}

func (f *filePreparation) markdownFrontmatter(ctx context.Context, text string, at int) (int, bool) {
	if !startsWithFrontmatter(text, at) {
		return at, true
	}

	envelope, proceed := readFrontmatter(ctx, text, at)
	if !proceed {
		f.issue(codePreparationCancelled, messagePreparationCancelled)
		return at, false
	}

	f.region(region{Kind: "frontmatter", Language: language.YAML, Span: envelope.span})

	_, supported := f.unitBackend(language.YAML, "frontmatter")
	if supported && envelope.closed && envelope.body.End > envelope.body.Start {
		view, err := source.NewView(text, []source.Span{envelope.body})
		if err != nil {
			f.issue(report.GapSourceMapError, "Frontmatter mapping failed.")
		} else {
			f.addUnit(ctx, language.YAML, "frontmatter", envelope.body, view)
		}
	} else {
		f.issue("frontmatter_semantics_unavailable", "Frontmatter YAML interpretation is unavailable; raw bytes remain subject to all rules.")
	}

	if !envelope.closed {
		f.issue("unterminated_frontmatter", "Frontmatter has no closing delimiter; structure is uncertain.")

		if f.physicalSkill() {
			f.workflow = &workflowAnnotations{partial: true}
		}
	}

	return envelope.span.End, true
}

func prepare(ctx context.Context, file artifact.File, budget *parseBudget, registry parse.Registry, memberName string) (out File) {
	if memberName == "" {
		memberName = file.Metadata().Path
	}

	out = File{
		file: file, budget: budget, registry: registry, hostConfigName: memberName,
		classification: filetype.Inspect(file.Metadata().Path, file.Content(), file.Metadata().Executable),
	}

	projection := (*filePreparation)(&out)
	if file.GeneratedName() {
		// A synthetic .txt label cannot establish filename deception. Keep all
		// detected languages, executable hints and raw/decoded analysis intact.
		out.classification.Conflict = false
	}

	if ctx == nil || ctx.Err() != nil {
		projection.issue(codePreparationCancelled, messagePreparationCancelled)
		return out
	}

	if file.Metadata().Kind == report.FileKindText {
		out.foldedPattern, out.isASCII = textmatch.FoldPattern(file.Content())
		out.grams = textmatch.IndexGrams(out.foldedPattern)
	} else {
		out.foldedPattern, out.isASCII = textmatch.FoldASCII(file.Content())
	}

	if file.Metadata().Kind != report.FileKindText {
		return out
	}

	out.index = source.NewIndex(file.Content())

	projection.prepareSecurityViews(ctx)

	projection.prepareFileUnits(ctx)
	projection.prepareNamedHookShell(ctx)

	// Any text file may contain an embedded document, including LICENSE, JSON
	// or source code. Parsing its containers never grants trust.
	projection.markdown(ctx)

	return out
}

func nextLine(text string, start int) line {
	n := strings.IndexByte(text[start:], '\n')

	end, next := len(text), len(text)
	if n >= 0 {
		end = start + n
		next = end + 1
	}

	if end > start && text[end-1] == '\r' {
		end--
	}

	return line{start: start, end: end, next: next}
}

func fenceLanguage(info string) string {
	fields := strings.Fields(info)
	if len(fields) == 0 {
		return language.Unknown
	}

	return language.Normalize(fields[0])
}

func (f *filePreparation) prepareSecurityViews(ctx context.Context) {
	if len(f.file.Content()) > securitytext.MaxScanBytes-f.budget.securityBytes {
		f.issue("security_reconstruction_limit", "Aggregate security-text reconstruction budget exhausted; raw checks remain available.")
	} else {
		f.budget.securityBytes += len(f.file.Content())

		views, limited := securitytext.Views(ctx, f.file.Content())
		for _, v := range views {
			folded, ascii := textmatch.FoldPattern(v.Text())
			f.securityViews = append(f.securityViews, SecurityView{View: v, Folded: folded, ASCII: ascii, Grams: textmatch.IndexGrams(folded)})
		}

		if limited {
			f.issue("security_reconstruction_limit", "Security-text reconstruction exceeded its source, mapping or runtime budget; raw checks remain available.")
		}
	}
}

// Every whole-file language candidate shares one immutable mapping. A renamed
// or conflicting source can select several backends without rebuilding bytes.
func (f *filePreparation) prepareFileUnits(ctx context.Context) {
	seen := map[string]bool{}

	var languages []string

	for _, hint := range f.classification.Languages {
		if !language.Structured(hint.Language) || seen[hint.Language] {
			continue
		}

		seen[hint.Language] = true
		languages = append(languages, hint.Language)
	}

	if len(languages) == 0 {
		return
	}

	span := source.Span{End: len(f.file.Content())}

	view, err := source.NewView(f.file.Content(), []source.Span{span})
	if err != nil {
		f.issue(report.GapSourceMapError, messageSourceMapError)
		return
	}

	for _, lang := range languages {
		f.addUnit(ctx, lang, "file", span, view)
	}
}
