package markdown

import (
	"bytes"

	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"

	"github.com/yuin/goldmark/ast"
)

// Context describes a nested block in original byte coordinates.
type Context struct {
	Kind string
	Span source.Span
}

func (p *preparation) contexts(root ast.Node, offset int) ([]Context, string) {
	var (
		out   []Context
		lists []int
	)

	code := make(map[ast.Node]source.Span, len(p.blocks))
	for _, block := range p.blocks {
		code[block.node] = blockSpan(block)
	}

	failure := ""

	err := ast.Walk(root, func(n ast.Node, enter bool) (ast.WalkStatus, error) {
		if err := p.ctx.Err(); err != nil {
			return ast.WalkStop, err
		}

		p.operations++
		if p.operations > maxOperations || len(out) > maxNodes || len(lists) > maxDepth {
			failure = "markdown_structure_limit"
			return ast.WalkStop, nil
		}

		if n.Kind() == ast.KindListItem {
			if enter {
				lists = append(lists, len(out))
				out = append(out, Context{Kind: "list_item"})
			} else {
				i := lists[len(lists)-1]
				lists = lists[:len(lists)-1]

				if out[i].Span.End == 0 {
					out = out[:i]
				}
			}

			return ast.WalkContinue, nil
		}

		if !enter {
			return ast.WalkContinue, nil
		}

		kind, span := contextSpan(n, code)
		if kind == "" || span.Start == span.End {
			return ast.WalkContinue, nil
		}

		if span.Start < 0 || span.Start > span.End || span.End > len(p.buffer) {
			failure = report.GapSourceMapError
			return ast.WalkStop, nil
		}

		span.Start += offset

		span.End += offset
		p.extendLists(out, lists, offset, span)
		out = append(out, Context{Kind: kind, Span: span})

		return ast.WalkSkipChildren, nil
	})
	if err != nil {
		return nil, codePreparationCancelled
	}

	if failure != "" {
		return nil, failure
	}

	return out, ""
}

func contextSpan(n ast.Node, code map[ast.Node]source.Span) (string, source.Span) {
	if span, ok := code[n]; ok {
		return "code", span
	}

	kind := "paragraph"

	switch n.(type) {
	case *ast.Heading:
		kind = "heading"
	case *ast.Paragraph, *ast.TextBlock:
	default:
		return "", source.Span{}
	}

	lines := n.Lines()
	if lines.Len() == 0 {
		return "", source.Span{}
	}

	return kind, source.Span{Start: lines.At(0).Start, End: lines.At(lines.Len() - 1).Stop}
}

func (p *preparation) extendLists(out []Context, lists []int, offset int, span source.Span) {
	for _, i := range lists {
		if out[i].Span.End == 0 {
			out[i].Span.Start = offset + bytes.LastIndexByte(p.buffer[:span.Start-offset], '\n') + 1
		}

		out[i].Span.End = span.End
	}
}
