package report

import (
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
)

const SkillWorkflowSchema = "scout.skill-workflows/v1"

type SkillWorkflowStatus string

const (
	WorkflowMatch      SkillWorkflowStatus = "match"
	WorkflowMismatch   SkillWorkflowStatus = "mismatch"
	WorkflowUnverified SkillWorkflowStatus = "unverified"
)

type SkillWorkflowReason string

const (
	WorkflowExample        SkillWorkflowReason = "unsupported_example"
	WorkflowSyntax         SkillWorkflowReason = "unsupported_syntax"
	WorkflowLink           SkillWorkflowReason = "artifact_link_unproven"
	WorkflowSource         SkillWorkflowReason = "source_unavailable"
	WorkflowLanguage       SkillWorkflowReason = "unsupported_language"
	WorkflowParserDisabled SkillWorkflowReason = "parser_disabled"
	WorkflowParserMissing  SkillWorkflowReason = "parser_unavailable"
	WorkflowOutput         SkillWorkflowReason = "output_unproven"
	WorkflowRuntime        SkillWorkflowReason = "runtime_context_unverified"
	WorkflowLimit          SkillWorkflowReason = "work_limit"
)

const (
	MaxSkillWorkflowsPerTarget = 32
	MaxSkillWorkflowsPerRun    = 128
)

// SkillWorkflows records the independent coverage of marked skill examples.
type SkillWorkflows struct {
	Schema       string          `json:"schema"`
	Completeness Completeness    `json:"completeness"`
	Matches      int             `json:"matches"`
	Mismatches   int             `json:"mismatches"`
	Unverified   int             `json:"unverified"`
	Omitted      int             `json:"omitted"`
	Truncated    bool            `json:"truncated,omitempty"`
	Examples     []SkillWorkflow `json:"examples"`
}

type SkillWorkflow struct {
	Status   SkillWorkflowStatus `json:"status"`
	Reason   SkillWorkflowReason `json:"reason,omitempty"`
	Language string              `json:"language,omitempty"`
	Marker   WorkflowLocation    `json:"marker"`
	Producer *WorkflowLocation   `json:"producer,omitempty"`
	Consumer *WorkflowLocation   `json:"consumer,omitempty"`
	Output   *WorkflowLocation   `json:"output,omitempty"`
}

type WorkflowLocation struct {
	Location Location `json:"location"`
	Evidence Evidence `json:"evidence"`
}

func validateSkillWorkflows(analysis Analysis) error {
	section := analysis.SkillWorkflows
	if section == nil {
		return nil
	}

	if section.Schema != SkillWorkflowSchema || section.Omitted < 0 ||
		len(section.Examples) > MaxSkillWorkflowsPerTarget || len(section.Examples) == 0 && section.Omitted == 0 {
		return errors.New("invalid skill workflow section")
	}

	files := make(map[string]File, len(analysis.Artifact.Files))
	for _, file := range analysis.Artifact.Files {
		files[file.Path] = file
	}

	matches, mismatches, unverified := 0, 0, 0
	previous := Location{ByteStart: -1}

	for _, example := range section.Examples {
		marker := example.Marker.Location
		if !validWorkflowLocation(example.Marker, files) || path.Base(marker.Path) != "SKILL.md" ||
			marker.Path < previous.Path || marker.Path == previous.Path && marker.ByteStart <= previous.ByteStart {
			return errors.New("invalid or unordered skill workflow marker")
		}

		previous = marker

		if err := validateWorkflowExample(example, files); err != nil {
			return err
		}

		switch example.Status {
		case WorkflowMatch, WorkflowMismatch:
			if example.Status == WorkflowMatch {
				matches++
			} else {
				mismatches++
			}
		case WorkflowUnverified:
			unverified++
		default:
			return errors.New("invalid skill workflow status")
		}
	}

	completeness := Complete
	if unverified != 0 || section.Omitted != 0 || section.Truncated {
		completeness = Partial
	}

	if section.Completeness != completeness || section.Matches != matches ||
		section.Mismatches != mismatches || section.Unverified != unverified {
		return errors.New("invalid skill workflow counts or completeness")
	}

	return nil
}

func validateWorkflowExample(example SkillWorkflow, files map[string]File) error {
	if !validWorkflowLanguage(example.Language) {
		return errors.New("invalid skill workflow language")
	}

	for _, point := range []*WorkflowLocation{example.Producer, example.Consumer, example.Output} {
		if point != nil && !validWorkflowLocation(*point, files) {
			return errors.New("invalid skill workflow evidence")
		}
	}

	marker := example.Marker.Location
	if example.Producer != nil && example.Producer.Location.Path != marker.Path ||
		example.Consumer != nil && example.Consumer.Location.Path != marker.Path {
		return errors.New("skill workflow commands must belong to the marked document")
	}

	if example.Status == WorkflowUnverified {
		if !validWorkflowReason(example.Reason) {
			return errors.New("invalid skill workflow reason")
		}

		return nil
	}

	if example.Reason != "" || example.Language == "" || example.Producer == nil || example.Consumer == nil || example.Output == nil ||
		example.Producer.Location.ByteStart < marker.ByteEnd || example.Consumer.Location.ByteStart < example.Producer.Location.ByteEnd {
		return errors.New("verified skill workflow lacks ordered evidence")
	}

	return nil
}

func validWorkflowLanguage(lang string) bool {
	switch lang {
	case "", "shell", "python", "javascript", "typescript", "go", "sql", "powershell":
		return true
	default:
		return false
	}
}

func validWorkflowReason(reason SkillWorkflowReason) bool {
	switch reason {
	case WorkflowExample, WorkflowSyntax, WorkflowLink, WorkflowSource, WorkflowLanguage,
		WorkflowParserDisabled, WorkflowParserMissing, WorkflowOutput, WorkflowRuntime, WorkflowLimit:
		return true
	default:
		return false
	}
}

func validWorkflowLocation(point WorkflowLocation, files map[string]File) bool {
	loc, evidence := point.Location, point.Evidence
	file, ok := files[loc.Path]

	return ok && file.Kind == FileKindText && file.Status == CaptureCaptured && !loc.Derived &&
		loc.Coordinates == CoordinatesText && loc.ByteStart >= 0 && loc.ByteEnd > loc.ByteStart &&
		int64(loc.ByteEnd) <= file.Size && loc.StartLine > 0 && loc.EndLine >= loc.StartLine &&
		loc.StartColumn > 0 && loc.EndColumn > 0 && (loc.EndLine != loc.StartLine || loc.EndColumn > loc.StartColumn) &&
		evidence.FileSHA256 == file.SHA256 && environmentSpanHash(evidence.FileSHA256) && environmentSpanHash(evidence.SpanSHA256)
}

func writeSkillWorkflows(out *strings.Builder, section *SkillWorkflows, markdown bool) {
	if section == nil {
		return
	}

	quote := strconv.QuoteToASCII

	if markdown {
		out.WriteString("### Skill workflows\n\n")

		quote = mdCode
	} else {
		out.WriteString("\nSkill workflows\n")
	}

	_, _ = fmt.Fprintf(out, "Coverage %s. %d matched, %d mismatched, %d unverified, %d omitted.\n",
		section.Completeness, section.Matches, section.Mismatches, section.Unverified, section.Omitted)
	if section.Truncated {
		out.WriteString("Some marked examples could not be enumerated.\n")
	}

	if markdown {
		out.WriteByte('\n')
	}

	for _, example := range section.Examples {
		_, _ = fmt.Fprintf(out, "- %s at %s", example.Status, workflowPosition(example.Marker, quote))
		if example.Reason != "" {
			_, _ = fmt.Fprintf(out, " (%s)", example.Reason)
		}

		for _, point := range []struct {
			name string
			at   *WorkflowLocation
		}{{"producer", example.Producer}, {"consumer", example.Consumer}, {"JSON output", example.Output}} {
			if point.at != nil {
				_, _ = fmt.Fprintf(out, ", %s %s", point.name, workflowPosition(*point.at, quote))
			}
		}

		out.WriteByte('\n')
	}

	out.WriteByte('\n')
}

func workflowPosition(point WorkflowLocation, quote func(string) string) string {
	loc := point.Location

	return quote(loc.Path + ":" + strconv.Itoa(loc.StartLine))
}
