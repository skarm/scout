// Package skillworkflow checks bounded producer/consumer examples against captured sources.
package skillworkflow

import (
	"context"
	"path"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/artifactpath"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/markdown"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

const (
	maxExampleBytes  = 2 << 10
	maxHelperBytes   = 8 << 10
	maxRetainedBytes = 512 << 10
	maxInventoryWork = 8192
	maxJSONKeys      = 128
	maxJSONDepth     = 16
)

type suppressKey struct{}

// Suppress skips advisory work in operations with their own transport or aggregate deadline.
func Suppress(ctx context.Context) context.Context {
	return context.WithValue(ctx, suppressKey{}, true)
}

func Suppressed(ctx context.Context) bool {
	return ctx.Value(suppressKey{}) != nil
}

type input struct {
	file  artifact.File
	unit  document.Unit
	index source.Index
}

type candidate struct {
	input
	marker     markdown.Workflow
	incomplete bool
}

type Batch struct {
	candidates []candidate
	helpers    map[string]input
	omitted    int
	truncated  bool
	helperCap  bool
}

// Capture retains only bounded physical inputs from the existing preparation pass.
func Capture(ctx context.Context, docs []document.File) *Batch {
	batch := &Batch{}
	retained := 0

	for _, doc := range docs {
		if ctx.Err() != nil {
			return nil
		}

		batch.truncated = batch.truncated || doc.WorkflowPartial()

		if !doc.HasWorkflows() {
			continue
		}

		bytes := len(doc.Artifact().Content())

		keep := bytes <= maxRetainedBytes-retained && len(batch.candidates) < report.MaxSkillWorkflowsPerTarget
		if keep {
			retained += bytes
		}

		for _, marker := range doc.Workflows() {
			if !keep || len(batch.candidates) >= report.MaxSkillWorkflowsPerTarget {
				batch.omitted++
				continue
			}

			unit, _ := doc.UnitAt(language.Shell, markdown.FencedCode, marker.Fence)
			batch.candidates = append(batch.candidates, candidate{
				input: input{doc.Artifact(), unit, doc.Index()}, marker: marker, incomplete: doc.WorkflowPartial(),
			})
		}
	}

	if len(batch.candidates) == 0 && batch.omitted == 0 {
		return nil
	}

	helperBytes := 0

	for i, doc := range docs {
		if i >= maxInventoryWork || ctx.Err() != nil {
			batch.helperCap = true
			break
		}

		file := doc.Artifact()
		meta := file.Metadata()

		lang := helperLanguage(meta.Path)
		if lang == "" || meta.Kind != report.FileKindText || meta.Size > maxHelperBytes {
			continue
		}

		if len(batch.helpers) >= maxInventoryWork || len(file.Content()) > maxRetainedBytes-helperBytes {
			batch.helperCap = true
			continue
		}

		if batch.helpers == nil {
			batch.helpers = make(map[string]input)
		}

		unit, _ := doc.UnitAt(lang, "file", source.Span{})
		batch.helpers[meta.Path] = input{file, unit, doc.Index()}
	}

	return batch
}

func helperLanguage(name string) string {
	switch path.Ext(name) {
	case ".sh", ".bash":
		return language.Shell
	case ".py":
		return language.Python
	case ".js":
		return language.JavaScript
	case ".ts":
		return language.TypeScript
	case ".go":
		return language.Go
	case ".sql":
		return language.SQL
	case ".ps1":
		return "powershell"
	default:
		return ""
	}
}

// Evaluate uses only immutable input captured by the engine.
func (b *Batch) Evaluate(ctx context.Context, inventory report.Artifact, limit int) *report.SkillWorkflows {
	section := &report.SkillWorkflows{
		Schema: report.SkillWorkflowSchema, Completeness: report.Complete,
		Examples: []report.SkillWorkflow{}, Omitted: b.omitted, Truncated: b.truncated,
	}

	var spellings pathSpellings

	for i, candidate := range b.candidates {
		if i >= limit || ctx.Err() != nil {
			section.Omitted += len(b.candidates) - i
			break
		}

		example, ok := b.check(ctx, inventory, &spellings, candidate)
		if !ok {
			section.Omitted++
			continue
		}

		switch example.Status {
		case report.WorkflowMatch:
			section.Matches++
		case report.WorkflowMismatch:
			section.Mismatches++
		default:
			section.Unverified++
		}

		section.Examples = append(section.Examples, example)
	}

	if section.Unverified != 0 || section.Omitted != 0 || section.Truncated {
		section.Completeness = report.Partial
	}

	return section
}

func location(in input, span source.Span) *report.WorkflowLocation {
	content := in.file.Content()
	if span.Start < 0 || span.End <= span.Start || span.End > len(content) {
		return nil
	}

	index := in.index

	line, column, err := index.Position(span.Start)
	if err != nil {
		return nil
	}

	endLine, endColumn, err := index.Position(span.End)
	if err != nil {
		return nil
	}

	meta := in.file.Metadata()

	return &report.WorkflowLocation{
		Location: report.Location{
			Path: meta.Path, Coordinates: report.CoordinatesText, ByteStart: span.Start, ByteEnd: span.End,
			StartLine: line, StartColumn: column, EndLine: endLine, EndColumn: endColumn, Context: "skill-workflow",
		},
		Evidence: report.Evidence{FileSHA256: meta.SHA256, SpanSHA256: artifact.Hash([]byte(content[span.Start:span.End]))},
	}
}

func (in input) unitLocation(span source.Span) *report.WorkflowLocation {
	physical, err := in.unit.View.Original(span)
	if err != nil {
		return nil
	}

	return location(in, physical)
}

func localPath(arg string) (string, bool) {
	name := strings.TrimPrefix(arg, "./")
	return name, !strings.HasPrefix(arg, "-") && artifactpath.Validate(name, 512, 16) == nil
}

func entry(files []report.File, name string) (report.File, bool) {
	at, found := slices.BinarySearchFunc(files, name, func(file report.File, name string) int {
		return strings.Compare(file.Path, name)
	})
	if !found {
		return report.File{}, false
	}

	return files[at], true
}

func withinSkill(inventory report.Artifact, root, name string, output bool) bool {
	if !inventory.InventoryComplete {
		return false
	}

	files := inventory.Files
	if meta, found := entry(files, name); found && (output || meta.Status != report.CaptureCaptured) {
		return false
	}

	if output {
		// Treat any existing descendant as a directory at the output path.
		prefix := name + "/"

		at, _ := slices.BinarySearchFunc(files, prefix, func(file report.File, prefix string) int {
			return strings.Compare(file.Path, prefix)
		})
		if at < len(files) && strings.HasPrefix(files[at].Path, prefix) {
			return false
		}

		parent := path.Dir(name)
		if parent != root {
			// A deeper output needs a proven existing directory.
			at, _ := slices.BinarySearchFunc(files, parent+"/", func(file report.File, prefix string) int {
				return strings.Compare(file.Path, prefix)
			})
			if at == len(files) || !strings.HasPrefix(files[at].Path, parent+"/") || files[at].Status != report.CaptureCaptured {
				return false
			}
		}
	}

	for dir := path.Dir(name); dir != root; dir = path.Dir(dir) {
		if dir == "." {
			return false
		}

		if _, exists := entry(files, dir); exists {
			return false
		}

		if _, exists := entry(files, path.Join(dir, "SKILL.md")); exists {
			return false
		}
	}

	return true
}

func (b *Batch) helper(inventory report.Artifact, root, name, lang string) (input, report.SkillWorkflowReason) {
	name = path.Join(root, name)

	meta, present := entry(inventory.Files, name)
	if !present || !withinSkill(inventory, root, name, false) || meta.Kind != report.FileKindText {
		return input{}, report.WorkflowSource
	}

	ctxInput, retained := b.helpers[name]
	if meta.Size > maxHelperBytes || !retained && b.helperCap {
		return input{}, report.WorkflowLimit
	}

	if !retained {
		return input{}, report.WorkflowSource
	}

	switch lang {
	case "", "powershell":
		return ctxInput, ""
	case language.Python:
		if !frontend.BackendFor(lang).Available {
			return input{}, report.WorkflowParserMissing
		}

		if ctxInput.unit.ParserID == "" {
			return input{}, report.WorkflowParserDisabled
		}
	case language.JavaScript, language.TypeScript:
		if !scriptsyntax.Available() {
			return input{}, report.WorkflowParserMissing
		}
	}

	if ctxInput.unit.Status == "budget_exceeded" {
		return input{}, report.WorkflowLimit
	}

	if ctxInput.unit.Status != report.UnitParsedLimited {
		return input{}, report.WorkflowSyntax
	}

	return ctxInput, ""
}
