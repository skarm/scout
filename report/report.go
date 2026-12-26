package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
)

const (
	sarifSchemaURI = "https://json.schemastore.org/sarif-" + sarifVersion + ".json"
	sarifVersion   = "2.1.0"
)

type (
	// Explicit types keep SARIF's schema separate from the native JSON contract.
	sarif struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []run  `json:"runs"`
	}

	run struct {
		Tool               tool                        `json:"tool"`
		ColumnKind         string                      `json:"columnKind,omitempty"`
		NewlineSequences   []string                    `json:"newlineSequences,omitempty"`
		Results            *[]result                   `json:"results,omitempty"`
		Invocations        []invocation                `json:"invocations"`
		Properties         map[string]any              `json:"properties"`
		OriginalURIBaseIDs map[string]artifactLocation `json:"originalUriBaseIds,omitempty"`
	}

	tool struct {
		Driver driver `json:"driver"`
	}

	driver struct {
		Name    string `json:"name"`
		Version string `json:"version,omitempty"`
		Rules   []rule `json:"rules"`
	}

	rule struct {
		ID               string         `json:"id"`
		ShortDescription message        `json:"shortDescription"`
		FullDescription  message        `json:"fullDescription"`
		Help             *message       `json:"help,omitempty"`
		HelpURI          string         `json:"helpUri,omitempty"`
		Properties       map[string]any `json:"properties"`
	}

	message struct {
		Text string `json:"text"`
	}

	suppression struct {
		Kind   string `json:"kind"`
		Status string `json:"status"`
	}

	result struct {
		Suppressions        []suppression `json:"suppressions,omitempty"`
		RuleID              string        `json:"ruleId"`
		Level               string        `json:"level"`
		BaselineState       string        `json:"baselineState,omitempty"`
		Message             message       `json:"message"`
		Locations           []location    `json:"locations"`
		PartialFingerprints fingerprints  `json:"partialFingerprints"`
		Properties          any           `json:"properties"`
		RelatedLocations    []location    `json:"relatedLocations,omitempty"`
		CodeFlows           []codeFlow    `json:"codeFlows,omitempty"`
	}

	fingerprints struct {
		Occurrence *string `json:"occurrence/v1,omitempty"`
		Proposal   *string `json:"semanticProposal/v1,omitempty"`
	}

	// Match the key order of the former JSON map without sorting or boxing
	// individual values for every finding. Preserve null versus empty lists.
	findingProperties struct {
		AdvisoryIDs       []string            `json:"advisoryIds"`
		Category          string              `json:"category"`
		ComponentContexts []FindingContext    `json:"componentContexts"`
		ContextSignals    []string            `json:"contextSignals"`
		Evidence          Evidence            `json:"evidence"`
		FindingChange     string              `json:"findingChange,omitempty"`
		HookSources       []HookSourceContext `json:"hookSources,omitempty"`
		Method            string              `json:"method"`
		RelatedEvidence   []SourceRef         `json:"relatedEvidence"`
		RuleVersion       string              `json:"ruleVersion"`
		Severity          Severity            `json:"severity"`
		SignatureLinks    []SignatureLink     `json:"signatureLinks,omitempty"`
		SignatureNames    []string            `json:"signatureNames"`
		SourceLocation    Location            `json:"sourceLocation"`
	}

	codeFlow struct {
		ThreadFlows []threadFlow `json:"threadFlows"`
	}

	threadFlow struct {
		Locations []threadLocation `json:"locations"`
	}

	threadLocation struct {
		Location   location       `json:"location"`
		Kinds      []string       `json:"kinds"`
		Properties map[string]any `json:"properties,omitempty"`
	}

	location struct {
		PhysicalLocation physical `json:"physicalLocation"`
	}

	physical struct {
		ArtifactLocation artifactLocation `json:"artifactLocation"`
		Region           *region          `json:"region,omitempty"`
	}

	artifactLocation struct {
		URI       string `json:"uri"`
		URIBaseID string `json:"uriBaseId,omitempty"`
	}

	region struct {
		StartLine   int  `json:"startLine,omitempty"`
		StartColumn int  `json:"startColumn,omitempty"`
		EndLine     int  `json:"endLine,omitempty"`
		EndColumn   int  `json:"endColumn,omitempty"`
		ByteOffset  *int `json:"byteOffset,omitempty"`
		ByteLength  *int `json:"byteLength,omitempty"`
	}

	invocation struct {
		ExecutionSuccessful        bool           `json:"executionSuccessful"`
		ToolExecutionNotifications []notification `json:"toolExecutionNotifications"`
	}

	notification struct {
		Level     string     `json:"level"`
		Message   message    `json:"message"`
		Locations []location `json:"locations,omitempty"`
	}
)

//nolint:gochecknoglobals // SARIF message escaping is immutable and shared by exporters.
var sarifBraces = strings.NewReplacer("{", "{{", "}", "}}")

// SARIF 2.1.0 section 3.11.5 reserves single braces for placeholders.
func sarifMessage(text string) message {
	return message{Text: sarifBraces.Replace(text)}
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")

	return enc.Encode(v)
}

func terminal(w io.Writer, r Analysis, evaluation Evaluation) error {
	var b strings.Builder

	_, _ = fmt.Fprintf(&b, "Completeness: %s\nFiles: %d captured; derived objects: %d; analyzed objects: %d (%d text)\nFindings: %d (%s)\n",
		prettyLiteral(string(r.Coverage.Completeness)), r.Coverage.CapturedFiles, len(r.Extraction.Objects), r.Coverage.AnalyzedObjects, r.Coverage.TextFiles, len(r.Findings), severitySummary(r.Findings))
	writeAssessment(&b, r.Coverage.Assessment, strconv.QuoteToASCII)
	writeTerminalFindings(&b, r, evaluation)
	writeTerminalSemantic(&b, r)
	writeVulnerabilityExtras(&b, r, strconv.QuoteToASCII)
	writeHumanDiagnostics(&b, r.Diagnostics, false)
	writeValidationSummary(&b, r.Validation, false)
	writeSkillWorkflows(&b, r.SkillWorkflows, false)

	_, _ = fmt.Fprintf(&b, "\nInspection details\nscout %s\nProfile: %s\n", r.EngineVersion, r.Profile)
	if r.Artifact.SnapshotSHA256 != "" {
		_, _ = fmt.Fprintf(&b, "Snapshot: %s\n", prettyLiteral(r.Artifact.SnapshotSHA256))
	}

	if r.Inspection.Name != "" {
		_, _ = fmt.Fprintf(&b, "Inspection: %s\n", strconv.QuoteToASCII(r.Inspection.Name))

		writeInspectionChecks(&b, r.Inspection.Checks, false)
	}

	_, _ = fmt.Fprintf(&b, "Harness: %s\nPlugin interpretations: %d; components: %d\n", prettyLiteral(r.Components.RequestedHost), len(r.Components.Plugins), len(r.Components.Components))

	_, _ = fmt.Fprintf(&b, "Dependency declarations: %d (not a resolved install graph; see separate vulnerability lookup status)\n", len(r.Dependencies.Declarations))

	if r.Source != nil {
		_, _ = fmt.Fprintf(&b, "Remote input: %s; bytes SHA256=%s; expected checksum verified=%t\n", prettyLiteral(r.Source.Status), prettyLiteral(r.Source.BytesSHA256), r.Source.ExpectedChecksumVerified)
	}

	_, _ = fmt.Fprintf(&b, "Validation instructions: %s; SHA256=%s\n", prettyLiteral(r.Knowledge.Version), prettyLiteral(r.Knowledge.SHA256))
	writeExtras(&b, r, evaluation, false)

	b.WriteString("\nLimits of this result:\n")

	for _, s := range r.Limitations {
		_, _ = fmt.Fprintf(&b, "  %s\n", prettyLiteral(s))
	}

	_, err := io.WriteString(w, b.String())

	return err
}

func toSARIF(r Analysis, evaluation Evaluation) sarif {
	rules := sarifRules(r)
	files := sarifFiles(r)

	results := sarifFindings(r, evaluation, files)
	if r.Repository != nil && len(r.Repository.Entries) > 0 {
		rules = append(rules, rule{ID: "REPOSITORY-DECLARATION", Properties: map[string]any{"version": RepositoryVersion}, ShortDescription: sarifMessage("Static repository declaration"), FullDescription: sarifMessage("Static declarations and their local dependencies. Activation is conditional.")})
		results = append(results, repositorySARIF(r)...)
	}

	if len(r.Semantic.Proposals) > 0 {
		rules = append(rules, rule{
			ID:               "SEMANTIC-PROPOSAL",
			ShortDescription: message{Text: "Evidence-linked model proposal; human review required"},
			FullDescription:  message{Text: "Model classification with validated excerpt references; not independently verified static evidence or proof of intent."},
			Properties: map[string]any{
				"version": r.Semantic.PromptVersion,
				"method":  "semantic_proposal",
			},
		})
	}

	results = append(results, sarifProposals(r.Semantic)...)

	notes := sarifDiagnostics(r.Diagnostics, files)

	log := sarif{
		Schema:  sarifSchemaURI,
		Version: sarifVersion,
		Runs: []run{{
			Tool: tool{Driver: driver{
				Name:    "scout",
				Version: r.EngineVersion,
				Rules:   rules,
			}},
			ColumnKind:       sarifColumnKind(files),
			NewlineSequences: []string{"\r\n", "\n", "\r"},
			Results:          &results,
			Invocations: []invocation{{
				ExecutionSuccessful:        r.Coverage.Completeness == Complete,
				ToolExecutionNotifications: notes,
			}},
			Properties: map[string]any{
				"inspection":      r.Inspection,
				"knowledge":       r.Knowledge,
				"source":          r.Source,
				"dependencies":    r.Dependencies,
				"metadata":        r.Metadata,
				"vulnerabilities": r.Vulnerabilities,
				"signatures":      r.Signatures,
				"schemaVersion":   r.SchemaVersion,
				"profile":         r.Profile,
				"rulepackDigest":  r.RulepackDigest,
				"artifact":        r.Artifact,
				"coverage":        r.Coverage,
				"evaluation":      evaluation,
				"limits":          r.Limits,
				"analysisLimits":  r.AnalysisLimits,
				"extraction":      r.Extraction,
				"components":      r.Components,
				"validation":      r.Validation,
				"semantic":        r.Semantic,
				"limitations":     r.Limitations,
			},
		}},
	}
	if r.SkillWorkflows != nil {
		log.Runs[0].Properties["skillWorkflows"] = r.SkillWorkflows
	}

	return log
}

func writeInspectionChecks(b *strings.Builder, checks []InspectionCheck, markdown bool) {
	for _, check := range checks {
		state := "not selected"
		if check.Selected {
			state = "selected"
			if !check.Available {
				state = "selected, unavailable"
			}
		}

		if markdown {
			_, _ = fmt.Fprintf(b, "- %s: %s.\n", mdCode(check.ID), state)
		} else {
			_, _ = fmt.Fprintf(b, "  %s: %s\n", strconv.QuoteToASCII(check.ID), state)
		}
	}
}

func sarifCodeFlows(trace []TraceStep, files map[string]File) []codeFlow {
	if len(trace) == 0 {
		return nil
	}

	steps := make([]threadLocation, 0, len(trace))
	for _, step := range trace {
		l := step.Location

		loc := physical{
			ArtifactLocation: artifactLocation{URI: sourceURI(l.Path)},
			Region:           sarifRegion(l, files[l.Path]),
		}

		steps = append(steps, threadLocation{
			Location:   location{PhysicalLocation: loc},
			Kinds:      []string{step.Role},
			Properties: map[string]any{"evidence": step.Evidence},
		})
	}

	return []codeFlow{{ThreadFlows: []threadFlow{{Locations: steps}}}}
}

// Derived URIs name virtual objects; they must not be rewritten as local paths.
func sourceURI(path string) string {
	if strings.HasPrefix(path, ObjectPathPrefix) {
		return path
	}

	return (&url.URL{Path: path}).String()
}

func writeTerminalSemantic(b *strings.Builder, r Analysis) {
	if !r.Semantic.Enabled {
		b.WriteString("Semantic review: disabled (no source upload)\n")
	} else {
		_, _ = fmt.Fprintf(b, "Semantic review: %s; planned=%d validated=%d; model proposals=%d; assessments=%d\n", prettyLiteral(string(r.Semantic.Completeness)), len(r.Semantic.Tasks), r.Semantic.CompletedRequests, len(r.Semantic.Proposals), len(r.Semantic.Assessments))
		_, _ = fmt.Fprintf(b, "Proposal verification: %d assessments; a second model pass is not independent proof\n", len(r.Semantic.ProposalAssessments))

		for _, p := range r.Semantic.Proposals {
			_, _ = fmt.Fprintf(b, "\n[MODEL PROPOSAL — review required] %s; suggested severity=%s\n", prettyLiteral(p.Reason), prettyLiteral(string(p.SuggestedSeverity)))

			if p.KnowledgeTopicID != "" {
				_, _ = fmt.Fprintf(b, "  Knowledge topic: %s\n", prettyLiteral(p.KnowledgeTopicID))
				writeRuleGuidance(b, p.Guidance, nil, false)
			}

			for _, e := range p.Evidence {
				_, _ = fmt.Fprintf(b, "  Evidence: %s bytes[%d:%d]\n", strconv.QuoteToASCII(e.Path), e.ByteStart, e.ByteEnd)
			}
		}

		for _, a := range r.Semantic.ProposalAssessments {
			_, _ = fmt.Fprintf(b, "  Model assessment of proposal %s: %s (%s); original hypothesis retained\n", prettyLiteral(a.ProposalID), prettyLiteral(a.Verdict), prettyLiteral(a.Reason))
		}

		for _, a := range r.Semantic.Assessments {
			_, _ = fmt.Fprintf(b, "  Model assessment of %s: %s (%s); static finding retained\n", prettyLiteral(a.FindingID), prettyLiteral(a.Verdict), prettyLiteral(a.Reason))
		}
	}
}

func writeTerminalFindings(b *strings.Builder, r Analysis, evaluation Evaluation) {
	b.WriteString("\nStatic findings\n")

	if len(r.Findings) == 0 {
		b.WriteString("No retained static findings. Check completeness and coverage before treating this as a clean result.\n\n")
	}

	guides := ruleGuides(r.Rules)
	approved := approvedFindings(evaluation)

	provenance := make(map[string]DerivedObject, len(r.Extraction.Objects))
	for _, object := range r.Extraction.Objects {
		provenance[object.File.Path] = object
	}

	for _, f := range sortedFindings(r.Findings) {
		if object, ok := provenance[f.Location.Path]; ok {
			_, _ = fmt.Fprintf(b, "\nDerived object %s via %s from %s (offsets below refer to decoded bytes)\n", strconv.QuoteToASCII(object.MemberName), prettyLiteral(object.ExtractorID), strconv.QuoteToASCII(object.ParentPath))
		}

		if f.Location.Coordinates == CoordinatesBytes {
			_, _ = fmt.Fprintf(b, "\n[%s] %s %s bytes[%d:%d] (%s)\n  %s\n", prettyLiteral(string(f.Severity)), prettyLiteral(f.RuleID), strconv.QuoteToASCII(f.Location.Path), f.Location.ByteStart, f.Location.ByteEnd, prettyLiteral(f.Location.Context), prettyLiteral(f.Message))
		} else {
			_, _ = fmt.Fprintf(b, "\n[%s] %s %s:%d:%d (%s)\n  %s\n", prettyLiteral(string(f.Severity)), prettyLiteral(f.RuleID), strconv.QuoteToASCII(f.Location.Path), f.Location.StartLine, f.Location.StartColumn, prettyLiteral(f.Location.Context), prettyLiteral(f.Message))
		}

		if f.Location.HookEvent != "" {
			_, _ = fmt.Fprintf(b, "  Hook event: %s\n", strconv.QuoteToASCII(f.Location.HookEvent))
		}

		writeRuleGuidance(b, guides[f.RuleID], f.ContextSignals, false)

		if _, matched := approved[f.ID]; matched {
			b.WriteString("  Operator approved: this occurrence remains visible as evidence.\n")
		}

		for _, c := range f.Contexts {
			_, _ = fmt.Fprintf(b, "  Component: %s host=%s relation=%s activation=%s\n", prettyLiteral(c.ComponentID), prettyLiteral(c.Host), prettyLiteral(c.Relation), prettyLiteral(c.Activation))
		}

		for _, hook := range f.HookSources {
			_, _ = fmt.Fprintf(b, "  Hook source path (%s):\n", strconv.QuoteToASCII(hook.Event))
			for _, step := range hook.Steps {
				_, _ = fmt.Fprintf(b, "    %s:%d:%d\n", strconv.QuoteToASCII(step.Path), step.StartLine, step.StartColumn)
			}
		}

		for _, step := range f.Trace {
			if step.Location.Coordinates == CoordinatesBytes {
				_, _ = fmt.Fprintf(b, "  %s: %s bytes[%d:%d]\n", prettyLiteral(step.Role), strconv.QuoteToASCII(step.Location.Path), step.Location.ByteStart, step.Location.ByteEnd)
			} else {
				_, _ = fmt.Fprintf(b, "  %s: %s:%d:%d\n", prettyLiteral(step.Role), strconv.QuoteToASCII(step.Location.Path), step.Location.StartLine, step.Location.StartColumn)
			}
		}
	}
}

func sarifRules(r Analysis) []rule {
	rules := make([]rule, 0, len(r.Rules))
	for _, x := range r.Rules {
		item := rule{
			ID:               x.ID,
			ShortDescription: sarifMessage(x.Title),
			FullDescription:  sarifMessage(x.Description),
			Properties: map[string]any{
				"severity":   x.Severity,
				"version":    x.Version,
				"method":     x.Method,
				"limitation": x.Limitation,
			},
		}
		if x.Guidance != nil {
			help := sarifMessage(x.Guidance.Explanation + "\nRemediation: " + x.Guidance.Remediation + "\nReview: " + strings.Join(x.Guidance.ReviewChecks, "; ") + "\nConsider: " + strings.Join(x.Guidance.BenignConsiderations, "; "))
			item.Help = &help

			item.Properties["guidance"] = x.Guidance
			if len(x.Guidance.Sources) > 0 {
				item.HelpURI = x.Guidance.Sources[0].URL
			}
		}

		rules = append(rules, item)
	}

	return rules
}

func sarifFiles(r Analysis) map[string]File {
	files := make(map[string]File, len(r.Artifact.Files)+len(r.Extraction.Objects))
	for _, f := range r.Artifact.Files {
		files[f.Path] = f
	}

	for _, object := range r.Extraction.Objects {
		files[object.File.Path] = object.File
	}

	return files
}

func sarifColumnKind(files map[string]File) string {
	for _, file := range files {
		if file.Kind == FileKindText {
			return "unicodeCodePoints"
		}
	}

	return ""
}

func sarifRegion(loc Location, file File) *region {
	if loc.ByteEnd <= loc.ByteStart {
		return nil
	}

	if loc.Coordinates == CoordinatesBytes || file.Kind != FileKindText || (file.UTF8BOM && loc.ByteStart < len("\ufeff")) {
		return sarifByteRegion(loc.ByteStart, loc.ByteEnd-loc.ByteStart)
	}

	return &region{
		StartLine:   loc.StartLine,
		StartColumn: sarifColumn(file, loc.StartLine, loc.StartColumn),
		EndLine:     loc.EndLine,
		EndColumn:   sarifColumn(file, loc.EndLine, loc.EndColumn),
	}
}

func sarifByteRegion(offset, length int) *region {
	return &region{ByteOffset: &offset, ByteLength: &length}
}

func sarifColumn(file File, line, column int) int {
	if file.Kind == FileKindText && file.UTF8BOM && line == 1 && column > 1 {
		return column - 1
	}

	return column
}

func sarifFindings(r Analysis, evaluation Evaluation, files map[string]File) []result {
	suppressed := approvedFindings(evaluation)

	results := make([]result, 0, len(r.Findings))
	for i := range r.Findings {
		f := &r.Findings[i]

		level := "warning"
		if f.Severity.Rank() >= High.Rank() {
			level = "error"
		} else if f.Severity == Info {
			level = "note"
		}

		p := physical{
			ArtifactLocation: artifactLocation{URI: sourceURI(f.Location.Path)},
			Region:           sarifRegion(f.Location, files[f.Location.Path]),
		}

		item := result{
			RuleID:              f.RuleID,
			Level:               level,
			Message:             sarifMessage(f.Message),
			Locations:           []location{{PhysicalLocation: p}},
			PartialFingerprints: fingerprints{Occurrence: &f.ID},
			Properties: &findingProperties{
				Severity: f.Severity, Category: f.Category, Method: f.Method,
				RuleVersion: f.RuleVersion, Evidence: f.Evidence, SourceLocation: f.Location,
				ComponentContexts: f.Contexts, ContextSignals: f.ContextSignals,
				AdvisoryIDs: f.AdvisoryIDs, RelatedEvidence: f.RelatedEvidence,
				HookSources: f.HookSources, SignatureNames: f.SignatureNames, SignatureLinks: f.SignatureLinks,
			},
		}
		if _, matched := suppressed[f.ID]; matched {
			item.Suppressions = []suppression{{Kind: "external", Status: "accepted"}}
		}

		item.CodeFlows = sarifCodeFlows(f.Trace, files)

		results = append(results, item)
	}

	return results
}

func sarifProposals(semantic SemanticReport) []result {
	results := make([]result, 0, len(semantic.Proposals))
	for i := range semantic.Proposals {
		p := &semantic.Proposals[i]

		locations := make([]location, 0, len(p.Evidence))
		for _, e := range p.Evidence {
			start, length := e.ByteStart, e.ByteEnd-e.ByteStart
			locations = append(locations, location{PhysicalLocation: physical{
				ArtifactLocation: artifactLocation{URI: sourceURI(e.Path)},
				Region: &region{
					ByteOffset: &start,
					ByteLength: &length,
				},
			}})
		}

		results = append(results, result{
			RuleID:              "SEMANTIC-PROPOSAL",
			Level:               "warning",
			Message:             sarifMessage("Model proposal: " + p.Reason + ". Human review required; not a verified static finding."),
			Locations:           locations,
			PartialFingerprints: fingerprints{Proposal: &p.ID},
			Properties: map[string]any{
				"method":            "semantic_proposal",
				"suggestedSeverity": p.SuggestedSeverity,
				"evidence":          p.Evidence,
				"taskID":            p.TaskID,
				"upstreamRuleID":    p.UpstreamRuleID,
				"knowledgeTopicID":  p.KnowledgeTopicID,
				"guidance":          p.Guidance,
			},
		})
	}

	return results
}

func sarifDiagnostics(diagnostics []Diagnostic, files map[string]File) []notification {
	notes := make([]notification, 0, len(diagnostics))
	for _, d := range diagnostics {
		at := strconv.QuoteToASCII(d.Path)

		var locations []location

		if d.Path != "" && d.Line > 0 && d.Column > 0 {
			file := files[d.Path]
			column := sarifColumn(file, d.Line, d.Column)
			at += ":" + strconv.Itoa(d.Line) + ":" + strconv.Itoa(column)

			reg := &region{StartLine: d.Line, StartColumn: column}
			if file.Kind == FileKindText && file.UTF8BOM && d.Line == 1 && d.Column == 1 {
				reg = sarifByteRegion(0, len("\ufeff"))
			}

			locations = []location{{PhysicalLocation: physical{
				ArtifactLocation: artifactLocation{URI: sourceURI(d.Path)},
				Region:           reg,
			}}}
		}

		notes = append(notes, notification{
			Level:     "warning",
			Message:   sarifMessage(d.Code + " " + at + ": " + d.Message),
			Locations: locations,
		})
	}

	return notes
}
