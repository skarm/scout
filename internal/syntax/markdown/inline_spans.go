package markdown

import (
	"context"

	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"

	"github.com/yuin/goldmark/ast"
)

// InlineSpans locates paragraphs, headings and tight-list text in the original
// bytes. Each block has its own span. Code, HTML and link definitions are skipped.
// A failure code means the returned spans do not establish complete coverage.
func InlineSpans(ctx context.Context, original string, start int) ([]source.Span, string) {
	_, root, failure := prepareMarkdown(ctx, original, source.Span{Start: start, End: len(original)}, true)
	if failure != "" {
		return nil, failure
	}

	var spans []source.Span

	err := ast.Walk(root, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if err := ctx.Err(); err != nil {
			return ast.WalkStop, err
		}

		if !entering {
			return ast.WalkContinue, nil
		}

		switch node.(type) {
		case *ast.Paragraph, *ast.Heading, *ast.TextBlock:
			lines := node.Lines()
			if lines.Len() > 0 {
				span := source.Span{Start: start + lines.At(0).Start, End: start + lines.At(lines.Len()-1).Stop}
				if span.Start < start || span.End < span.Start || span.End > len(original) {
					failure = report.GapSourceMapError
					return ast.WalkStop, nil
				}

				spans = append(spans, span)
			}

			return ast.WalkSkipChildren, nil
		default:
			return ast.WalkContinue, nil
		}
	})
	if err != nil {
		return spans, codePreparationCancelled
	}

	return spans, failure
}
