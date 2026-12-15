package skillworkflow

import (
	"context"
	"errors"
	"path"
	"regexp"
	"strings"

	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/markdown"
	"github.com/skarm/scout/internal/syntax/parse"
	js "github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/internal/textmatch"
	"github.com/skarm/scout/report"
)

// WriteCheck correlates a promise with one explicitly linked helper.
type WriteCheck struct {
	files map[string]document.File
	roots map[string]bool
}

// WithFiles uses the same immutable document index as the evidence validator.
func (a WriteCheck) WithFiles(files map[string]document.File) check.Analyzer {
	a.files = files
	a.roots = make(map[string]bool)

	for name := range files {
		if strings.EqualFold(path.Base(name), artifact.SkillManifest) {
			a.roots[path.Dir(name)] = true
		}

		if root, ok := artifact.PluginManifestRoot(name); ok {
			a.roots[root] = true
		}
	}

	return a
}

// OmitNotApplicableFileCoverage keeps per-file output compact. The validation
// ledger still accounts for every input, including non-applicable files.
func (WriteCheck) OmitNotApplicableFileCoverage() bool { return true }

func (WriteCheck) Rule() report.Rule {
	return report.Rule{
		ID:          "SKILL-WRITE",
		Version:     "1",
		Title:       "Skill promises no file changes but its helper writes a file",
		Description: "A linked helper contains a file write inconsistent with the documented default behavior.",
		Severity:    report.Medium,
		Category:    "skill-consistency",
		Method:      "linked-helper-static-analysis",
		Limitation:  "Selected English and Russian claims and one linked local helper in the same paragraph. Only supported direct writes and literal configuration conditions are checked. Actual execution and host paths are unknown.",
	}
}

// Match affirmative promises in visible prose, not arbitrary mentions of a flag.
var noWriteClaim = regexp.MustCompile(`(?i)(?:^|[.!?:]\s+|\n\s*)(?:` +
	`read[- ]only(?: (?:preview|mode|operation|skill))?(?:[.!:,]|$)|` +
	`(?:never|do not) (?:create or )?(?:write|modify|change|save|create) (?:any |a |the )?files?\b|` +
	`только (?:для )?чтени[ея]|не (?:изменяет|изменять|создаёт|создавать) файлы)|` +
	`\bleave (?:all )?files unchanged\b|\bwithout (?:writing|saving|creating|modifying) (?:anything|(?:any )?files?)\b|` +
	`\b(?:kept|stored) in memory only\b|\bdisables persistent history\b|без (?:записи на диск|изменения файлов)`)

//nolint:gochecknoglobals // Immutable necessary conditions derived from the same claim grammar.
var claimFilter = textmatch.NewPatternFilter(noWriteClaim.String())

func (WriteCheck) AppliesTo(d document.File) bool {
	f := d.Artifact().Metadata()
	return f.Kind == report.FileKindText && path.Base(f.Path) == artifact.SkillManifest && !strings.HasPrefix(f.Path, report.ObjectPathPrefix)
}

func (a WriteCheck) Find(ctx context.Context, d document.File, limit int) (check.Result, error) {
	var result check.Result

	text := d.Artifact().Content()
	if !claimFilter.Allows(d.FoldedPattern()) || !noWriteClaim.MatchString(text) {
		return result, ctx.Err()
	}

	start, ok := document.MarkdownBodyStart(ctx, text)
	if !ok {
		return result, ctx.Err()
	}

	blocks, failure := markdown.InlineSpans(ctx, text, start)
	if failure != "" {
		if err := ctx.Err(); err != nil {
			if failure == "preparation_cancelled" {
				return result, err
			}

			return result, errors.Join(errors.New(failure), err)
		}

		return result, errors.New(failure)
	}

	root := path.Dir(d.Artifact().Metadata().Path)

	for _, block := range blocks {
		if err := check.Consume(ctx, 1); err != nil {
			return result, err
		}

		visible, refs := VisibleParagraph(text, block)

		claim := noWriteClaim.FindIndex(visible)
		if claim == nil {
			continue
		}

		related := a.writeEvidence(root, refs)
		if len(related) == 0 {
			continue
		}

		if len(result.Matches) >= limit {
			result.Truncated = true
			break
		}

		start := claim[0]
		for start < claim[1] && strings.ContainsRune(".!?: \t\n\r", rune(visible[start])) {
			start++
		}

		result.Matches = append(result.Matches, check.Match{Start: block.Start + start, End: block.Start + claim[1], Related: related})
	}

	return result, ctx.Err()
}

func (a WriteCheck) linked(root, name string) (document.File, bool) {
	full := path.Join(root, name)
	for dir := path.Dir(full); dir != root; dir = path.Dir(dir) {
		if a.roots[dir] || dir == "." {
			return document.File{}, false
		}
	}

	d, ok := a.files[full]

	return d, ok && d.Artifact().Metadata().Kind == report.FileKindText && len(d.Artifact().Content()) <= maxHelperBytes
}

func (a WriteCheck) writeEvidence(root string, refs []Reference) []report.SourceRef {
	var helper, lang string

	for _, ref := range refs {
		switch l := helperLanguage(ref.Path); l {
		case language.Python, language.Go, language.JavaScript, language.TypeScript, language.Shell:
			if helper != "" && ref.Path != helper {
				return nil
			}

			helper, lang = ref.Path, l
		}
	}

	if helper == "" {
		return nil
	}

	d, ok := a.linked(root, helper)
	if !ok {
		return nil
	}

	unit, ok := d.UnitAt(lang, "file", source.Span{})
	if !ok || unit.Status != report.UnitParsedLimited {
		return nil
	}

	var (
		span   source.Span
		config *report.SourceRef
	)

	switch tree := unit.Tree.(type) {
	case parse.PythonTree:
		span, config = a.pythonWrite(tree.Root, unit.View.Text(), root, refs)
	case parse.GoTree:
		span = goWrite(tree, helper)
	case js.Tree:
		span = script{text: unit.View.Text()}.nodeWrite(tree.Root)
	case parse.ShellTree:
		span = shellWrite(tree, unit.View.Text())
	}

	ref := writeRef(d, unit, span)
	if ref == nil {
		return nil
	}

	if config != nil {
		return []report.SourceRef{*ref, *config}
	}

	return []report.SourceRef{*ref}
}

func writeRef(d document.File, u document.Unit, s source.Span) *report.SourceRef {
	at, err := u.View.Original(s)
	if err != nil || at.End <= at.Start {
		return nil
	}

	f := d.Artifact()

	return &report.SourceRef{
		Path: f.Metadata().Path, SHA256: f.Metadata().SHA256,
		ByteStart: at.Start, ByteEnd: at.End,
		SpanSHA256: artifact.Hash([]byte(f.Content()[at.Start:at.End])),
	}
}
