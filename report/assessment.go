package report

import (
	"fmt"
	"strings"
)

// ProcessInvocation describes possible command shapes without recording argument values.
// Standalone marks a path rooted in a hypothetical invocation with unknown inputs.
// Caller locates the immediate wrapper call, if present.
type ProcessInvocation struct {
	InputLiteral       *SourceRef `json:"input_literal,omitempty"`
	Caller             *SourceRef `json:"caller,omitempty"`
	Standalone         bool       `json:"standalone,omitempty"`
	PossibleOptions    []int      `json:"possible_option_positions,omitempty"`
	DynamicOperands    bool       `json:"dynamic_operands,omitempty"`
	Program            string     `json:"program,omitempty"`
	Action             string     `json:"action,omitempty"`
	UnknownPositions   []int      `json:"unknown_positions,omitempty"`
	Runtime            []string   `json:"runtime_inputs,omitempty"`
	Effects            []string   `json:"effects,omitempty"`
	Options            []string   `json:"options,omitempty"`
	ArgumentCount      int        `json:"argument_count,omitempty"`
	PositionsTruncated bool       `json:"positions_truncated,omitempty"`
	OpenTail           bool       `json:"open_tail,omitempty"`
	Dynamic            bool       `json:"dynamic,omitempty"`
}

// ArchivePreflight records structural evidence only. Filesystem semantics,
// member types and the contents of the actual archive remain independent.
type ArchivePreflight struct {
	SyntaxOnly bool      `json:"syntax_only"`
	Loop       SourceRef `json:"loop"`
	Predicate  SourceRef `json:"predicate"`
	Rejection  SourceRef `json:"rejection"`
	Boundary   string    `json:"boundary"`
}

// CapturedArchive is a local candidate under a possible working directory.
// Extraction describes the captured bytes and does not attest runtime identity.
type CapturedArchive struct {
	DecodedSHA256 string `json:"decoded_sha256,omitempty"`
	Path          string `json:"path"`
	SHA256        string `json:"sha256"`
	Base          string `json:"base"`
	Extractor     string `json:"extractor"`
	Extraction    string `json:"extraction"`
	Members       int    `json:"members"`
	Skipped       int    `json:"skipped"`
}

type PythonOperation struct {
	ArchiveCandidates []CapturedArchive   `json:"archive_candidates,omitempty"`
	Preflight         *ArchivePreflight   `json:"archive_preflight,omitempty"`
	Invocations       []ProcessInvocation `json:"invocations,omitempty"`
	MemberChecks      []SourceRef         `json:"member_checks,omitempty"`
	PossibleWrites    []SourceRef         `json:"possible_writes,omitempty"`
	Kind              string              `json:"kind"`
	Location          SourceRef           `json:"location"`
	Inputs            []SourceRef         `json:"inputs,omitempty"`
}

// Assessment separates successful execution from resolved analysis obligations.
// Absent dimensions have no observations, never an implied completeness claim.
type Assessment struct {
	Imports          []ImportEvidence  `json:"import_evidence,omitempty"`
	Obligations      *Obligations      `json:"obligations,omitempty"`
	BuildTargets     []BuildTarget     `json:"build_targets,omitempty"`
	PackageEvidence  []PackageEvidence `json:"package_evidence,omitempty"`
	Captures         []CapturedBinding `json:"captures,omitempty"`
	RemoteServers    []RemoteServer    `json:"remote_servers,omitempty"`
	Evidence         *ExternalEvidence `json:"external_evidence,omitempty"`
	SourceCandidates []SourceCandidate `json:"source_candidates,omitempty"`
	EnvironmentReads []SchemaField     `json:"environment_reads,omitempty"`
	Endpoints        []Registration    `json:"mcp_endpoints,omitempty"`
	Hosts            []HostDeclaration `json:"hosts,omitempty"`
	Python           []PythonOperation `json:"python,omitempty"`
	Registrations    []Registration    `json:"registrations,omitempty"`
	Dimensions       []Dimension       `json:"dimensions"`
	Gaps             []AnalysisGap     `json:"gaps,omitempty"`
	Disabled         []string          `json:"disabled,omitempty"`
	OmittedReview    int               `json:"omitted_review,omitempty"`
	Omitted          int               `json:"omitted,omitempty"`
}

// Dimension counts individual observations, not percentages of program behavior.
type Dimension struct {
	Area          string `json:"area"`
	Completed     int    `json:"completed"`
	Unresolved    int    `json:"unresolved"`
	NotApplicable int    `json:"not_applicable"`
}

// AnalysisGap locates missing evidence without copying potentially sensitive values.
type AnalysisGap struct {
	Area   string `json:"area"`
	Reason string `json:"reason"`
	Check  string `json:"check,omitempty"`
	Path   string `json:"path,omitempty"`
	Start  int    `json:"byte_start,omitempty"`
	End    int    `json:"byte_end,omitempty"`
	Review bool   `json:"review,omitempty"`
}

func (a *Assessment) dimension(area string) *Dimension {
	for i := range a.Dimensions {
		if a.Dimensions[i].Area == area {
			return &a.Dimensions[i]
		}
	}

	a.Dimensions = append(a.Dimensions, Dimension{Area: area})

	return &a.Dimensions[len(a.Dimensions)-1]
}

// Observe records a resolved or inapplicable obligation.
func (a *Assessment) Observe(area string, applicable bool) {
	d := a.dimension(area)
	if applicable {
		d.Completed++
	} else {
		d.NotApplicable++
	}
}

// Missing retains bounded evidence and counts all unresolved obligations.
func (a *Assessment) Missing(g AnalysisGap) {
	a.dimension(g.Area).Unresolved++
	if len(a.Gaps) >= 1024 {
		a.Omitted++
		if g.Review {
			a.OmittedReview++
		}

		return
	}

	a.Gaps = append(a.Gaps, g)
}

// NeedsReview disallows automatic admission on unresolved material operations.
func (a *Assessment) NeedsReview() bool {
	if a == nil {
		return false
	}

	for _, g := range a.Gaps {
		if g.Review {
			return true
		}
	}

	return a.OmittedReview > 0
}

func writeAssessment(b *strings.Builder, a *Assessment, literal func(string) string) {
	if a == nil {
		return
	}

	if len(a.Gaps) > 0 || a.Omitted > 0 {
		_, _ = fmt.Fprintf(b, "Unresolved analysis obligations: %d (%d details omitted)\n", len(a.Gaps)+a.Omitted, a.Omitted+max(0, len(a.Gaps)-10))
		for _, g := range a.Gaps[:min(len(a.Gaps), 10)] {
			_, _ = fmt.Fprintf(b, "  %s %s %s [%d,%d)\n", literal(g.Area), literal(g.Reason), literal(g.Path), g.Start, g.End)
		}
	}

	if len(a.Disabled) > 0 {
		checks := make([]string, len(a.Disabled))
		for i, id := range a.Disabled {
			checks[i] = literal(id)
		}

		_, _ = fmt.Fprintf(b, "Unselected checks: %s\n", checks)
	}
}
