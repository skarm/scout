// Package skillworkflow checks bounded producer/consumer examples against captured sources.
package skillworkflow

import (
	"context"
	"path"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/markdown"
	"github.com/skarm/scout/internal/syntax/parse"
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

type input struct {
	file    artifact.File
	unit    document.Unit
	index   source.Index
	limited bool
}

type candidate struct {
	input
	fence      document.WorkflowFence
	steps      preparedSteps
	incomplete bool
}

type Batch struct {
	candidates       []candidate
	helpers          map[string]input
	emptyDirectories []string
	omitted          int
	truncated        bool
	parsers          parse.Registry
}

// Capture retains only bounded physical inputs from the existing preparation pass.
func Capture(ctx context.Context, docs []document.File, byPath map[string]document.File, emptyDirectories []string, parsers parse.Registry) *Batch {
	batch := &Batch{emptyDirectories: emptyDirectories, parsers: parsers}
	retained := 0

	for _, doc := range docs {
		if ctx.Err() != nil {
			return nil
		}

		batch.truncated = batch.truncated || doc.WorkflowPartial()
		if !doc.HasWorkflowFences() {
			continue
		}

		size := len(doc.Artifact().Content())
		keep := size <= maxRetainedBytes-retained
		first := len(batch.candidates)
		root := path.Dir(doc.Artifact().Metadata().Path)
		helperCode := func(lang, name string) bool {
			helper, found := byPath[path.Join(root, name)]
			if !found || helper.Artifact().Metadata().Kind != report.FileKindText {
				return false
			}

			code := helper.Artifact().Content()

			return len(code) <= maxHelperBytes && consumerCodeHint(lang, code)
		}

		for _, fence := range doc.Workflows() {
			unit, ok := doc.UnitAt(language.Shell, markdown.FencedCode, fence.Span)
			if !ok {
				continue
			}

			steps, recognized := prepareSteps(ctx, unit, helperCode)
			if !recognized {
				continue
			}

			if !keep || len(batch.candidates) >= report.MaxSkillWorkflowsPerTarget {
				batch.omitted++
				continue
			}

			batch.candidates = append(batch.candidates, candidate{
				input: input{file: doc.Artifact(), unit: unit, index: doc.Index()},
				fence: fence, steps: steps, incomplete: doc.WorkflowPartial(),
			})
		}

		if len(batch.candidates) > first {
			retained += size
		}
	}

	if len(batch.candidates) == 0 && batch.omitted == 0 {
		return nil
	}

	if !batch.retainEvidence(ctx, byPath) {
		return nil
	}

	return batch
}

func (b *Batch) retainEvidence(ctx context.Context, byPath map[string]document.File) bool {
	retained := 0

	for _, c := range b.candidates {
		if ctx.Err() != nil {
			return false
		}

		if c.incomplete || c.fence.Unclosed || len(c.unit.View.Text()) > maxExampleBytes || c.steps.reason != "" {
			continue
		}

		root := path.Dir(c.file.Metadata().Path)

		model, reader := c.steps.launch, c.steps.reader
		if model.helper != "" {
			b.retain(byPath, path.Join(root, model.helper), model.language, &retained)
		}

		if model.init != "" {
			b.retain(byPath, path.Join(root, model.init), "", &retained)
		}

		if search, ok := runtimeConfig(root, model); ok {
			b.retainRuntimeConfig(byPath, search, &retained)
		}

		if reader.helper != "" {
			b.retain(byPath, path.Join(root, reader.helper), "", &retained)
		}

		if model, ok := reader.nodeRuntime(); ok {
			search, _ := runtimeConfig(root, model)
			b.retainRuntimeConfig(byPath, search, &retained)
		}
	}

	return true
}

func (b *Batch) retain(docs map[string]document.File, name, lang string, bytes *int) {
	if previous, retained := b.helpers[name]; retained {
		if lang != "" && previous.unit.Language == "" && !previous.limited {
			previous.unit, _ = docs[name].UnitAt(lang, "file", source.Span{})
			b.helpers[name] = previous
		}

		return
	}

	doc, found := docs[name]
	if !found || doc.Artifact().Metadata().Kind != report.FileKindText {
		return
	}

	if b.helpers == nil {
		b.helpers = make(map[string]input)
	}

	file := doc.Artifact()

	size := len(file.Content())
	if size > maxHelperBytes || size > maxRetainedBytes-*bytes {
		b.helpers[name] = input{limited: true}
		return
	}

	unit, _ := doc.UnitAt(lang, "file", source.Span{})
	b.helpers[name] = input{file: file, unit: unit, index: doc.Index()}
	*bytes += size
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

	spellings := pathSpellings{emptyDirectories: b.emptyDirectories}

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

func (b *Batch) helper(inventory report.Artifact, spellings *pathSpellings, root, name, lang string) (input, report.SkillWorkflowReason) {
	name = path.Join(root, name)

	meta, present := entry(inventory.Files, name)
	if !present || !spellings.exact(name) || !withinSkill(inventory, root, name) || meta.Kind != report.FileKindText {
		return input{}, report.WorkflowSource
	}

	ctxInput, retained := b.helpers[name]
	if ctxInput.limited {
		return input{}, report.WorkflowLimit
	}

	if !retained {
		return input{}, report.WorkflowSource
	}

	switch lang {
	case "", "powershell", language.SQL:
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

	if ctxInput.unit.Status == report.UnitBudgetExceeded {
		return input{}, report.WorkflowLimit
	}

	if ctxInput.unit.Status != report.UnitParsedLimited {
		return input{}, report.WorkflowSyntax
	}

	return ctxInput, ""
}
