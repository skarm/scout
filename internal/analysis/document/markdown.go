package document

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/markdown"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

func (f *filePreparation) physicalSkill() bool {
	return f.file.BaseName() == artifact.SkillManifest && !strings.HasPrefix(f.file.Metadata().Path, report.ObjectPathPrefix)
}

func (f *filePreparation) markdownBody(ctx context.Context, text string, at int) {
	if len(text)-at > markdown.MaxScanBytes-f.budget.markdownBytes {
		f.issue("markdown_scan_budget", "Aggregate Markdown parsing budget exhausted; raw checks remain available.")

		if f.physicalSkill() {
			f.workflow = &workflowAnnotations{partial: true}
		}

		return
	}

	f.budget.markdownBytes += len(text) - at

	var result markdown.Result
	if f.physicalSkill() {
		result = markdown.ParseSkill(ctx, text, at)
		workflow := workflowAnnotations{partial: result.Failure != ""}

		for _, block := range result.Blocks {
			if block.Kind == markdown.FencedCode && fenceLanguage(block.Info) == language.Shell {
				opening := block.Span
				if n := strings.IndexAny(text[opening.Start:opening.End], "\r\n"); n >= 0 {
					opening.End = opening.Start + n
				}

				if opening.End == opening.Start {
					workflow.partial = true
					continue
				}

				workflow.fences = append(workflow.fences, WorkflowFence{
					Span: block.Span, Opening: opening, Unclosed: block.Unclosed,
				})
			}
		}

		if len(workflow.fences) != 0 || workflow.partial {
			f.workflow = &workflow
		}
	} else {
		result = markdown.Parse(ctx, text, at)
	}

	f.markdownContexts = result.Contexts
	if !f.publishMarkdown(ctx, result) {
		return
	}

	for _, span := range result.Opaque {
		if span.End-span.Start > markdown.MaxScanBytes-f.budget.markdownBytes {
			f.issue("markdown_scan_budget", "Aggregate Markdown parsing budget exhausted; raw checks remain available.")
			return
		}

		f.budget.markdownBytes += span.End - span.Start
		if !f.publishMarkdown(ctx, markdown.ParseOpaque(ctx, text, span)) {
			return
		}
	}
}

func (f *filePreparation) publishMarkdown(ctx context.Context, result markdown.Result) bool {
	if result.Failure != "" {
		f.issue(result.Failure, "Markdown preparation stopped at a cancellation, parser failure or structural budget; available code blocks and raw checks remain available.")
	}

	if result.HTML && (result.BlockHTML || !instructionContainers(f.file.Content(), result.Opaque)) {
		f.issue("markdown_container_unsupported", "HTML block boundaries were parsed, but HTML and embedded runtime semantics remain unverified; raw checks still run.")
	}

	for _, block := range result.Blocks {
		if ctx.Err() != nil {
			f.issue(codePreparationCancelled, messagePreparationCancelled)
			return false
		}

		lang := fenceLanguage(block.Info)
		if block.Kind == markdown.IndentedCode {
			lang = indentedLanguage(block.View.Text())
		}

		if !f.region(region{Kind: block.Kind, Language: lang, Span: block.Span}) {
			return false
		}

		if block.Unclosed {
			f.issue("unclosed_fence", "A fence has no explicit closing delimiter before its container or file ends; its content remains subject to analysis.")
		}

		if block.Failure != "" {
			code := block.Failure
			if code == "source_limit" {
				code = lang + "_source_limit"
			}

			f.issue(code, "An embedded source view exceeded a byte/segment budget or could not be mapped to captured bytes.")

			continue
		}

		if f.proseBlock(ctx, block, lang) {
			continue
		}

		if strings.TrimSpace(block.View.Text()) != "" {
			f.addUnit(ctx, lang, block.Kind, block.Span, block.View)
		}
	}

	return true
}

func indentedLanguage(text string) string {
	id := language.Unknown

	for _, hint := range language.Detect("", text) {
		if !language.Structured(hint.Language) {
			continue
		}

		if id != language.Unknown && id != hint.Language {
			return language.Unknown
		}

		id = hint.Language
	}

	return id
}

// These markers can delimit instruction sections without HTML semantics.
// Keep the opaque pass for every region, including code between markers.
func instructionContainers(text string, regions []source.Span) bool {
	var open string

	seen := false

	for _, span := range regions {
		for line := range strings.SplitSeq(text[span.Start:span.End], "\n") {
			line = strings.TrimSpace(line)
			if !strings.Contains(line, "<") {
				continue
			}

			if open != "" {
				if line != open {
					return false
				}

				open = ""

				continue
			}

			if !strings.HasPrefix(line, "<") || !strings.HasSuffix(line, ">") {
				return false
			}

			name := line[1 : len(line)-1]
			if !sectionName(name) {
				return false
			}

			seen = true
			open = "</" + name + ">"
		}
	}

	return seen && open == ""
}

// Recognize only entire, unchanged prose blocks. The enclosing file still
// receives every byte check, regardless of its filename.
func (f *filePreparation) proseBlock(ctx context.Context, block markdown.Block, lang string) bool {
	text := block.View.Text()
	if block.Kind == markdown.IndentedCode && lang == language.Unknown {
		// Source indentation alone does not introduce another language.
		for _, unit := range f.units {
			if unit.Origin != "file" || unit.Status != report.UnitParsedLimited || block.Span.Start < unit.Span.Start || block.Span.End > unit.Span.End {
				continue
			}

			switch unit.Language {
			case language.Python, language.JavaScript, language.TypeScript:
				return true
			}
		}

		return indentedProse(text)
	}

	if lang != language.Markdown && block.Info != "" {
		return false
	}

	if block.Info == "" && structuredExample(text) {
		return true
	}

	if len(text) > markdown.MaxScanBytes-f.budget.markdownBytes {
		return false
	}

	f.budget.markdownBytes += len(text)
	inner := markdown.Parse(ctx, text, 0)

	if inner.Failure != "" || inner.HTML || len(inner.Blocks) > 0 {
		return false
	}

	if lang == language.Markdown {
		return true
	}

	return (inner.HasHeading || inner.HasList) && markdownExample(text, inner.HasList)
}

// A fenced list of Go statements is valid inside a function. Project the
// wrapper onto the boundary runes so interior evidence keeps its source bytes.
// Both attempts spend the shared parser budget.
func (f *filePreparation) goFragment(ctx context.Context, original Unit) Unit {
	text := original.View.Text()
	_, first := utf8.DecodeRuneInString(text)

	_, last := utf8.DecodeLastRuneInString(text)
	if first+last > len(text) || first == 0 || strings.HasPrefix(strings.TrimSpace(text), "package ") {
		return original
	}

	view, err := original.View.Replace([]source.Replacement{
		{Span: source.Span{End: first}, Text: "package example\nfunc _(){\n" + text[:first]},
		{Span: source.Span{Start: len(text) - last, End: len(text)}, Text: text[len(text)-last:] + "\n}\n"},
	})
	if err != nil {
		return original
	}

	retry := f.parseUnit(ctx, original.Language, original.Origin, original.Span, view)
	if retry.Status != report.UnitParsedLimited {
		return original
	}

	return retry
}
