package configuration

import (
	"slices"
	"strings"

	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

type operandSpan struct {
	path           string
	depth          int
	start, end     int
	role, relation string
}
type fileOperands []operandSpan

func (f *frame) recordOperands(call, handle *jsNode, access string) {
	var spans fileOperands
	if handle != nil {
		spans = f.operand(spans, handle, "receiver")
	} else {
		for i, arg := range operandArguments(jsArgs(call.Child("arguments"))) {
			if i > 1 || i == 1 && access != "transfer" {
				break
			}

			if arg.Kind == "spread_element" {
				spans = f.operand(spans, arg, "spread")
				break
			}

			if i == 0 {
				spans = f.operand(spans, arg, "source")
			} else if access == "transfer" {
				spans = f.operand(spans, arg, "destination")
			}
		}
	}

	f.x.operands = append(f.x.operands, spans)
}

func (f *frame) operand(spans fileOperands, n *jsNode, role string) fileOperands {
	relation := "expression"

	for depth := 0; n != nil && depth < 16; depth++ {
		at, err := f.s.u.View.Original(source.Span{Start: n.Start, End: n.End})
		if err != nil {
			f.cause(n, "operand_projection")
			break
		}

		spans = append(spans, operandSpan{f.s.d.Artifact().Metadata().Path, len(f.via), at.Start, at.End, role, relation})

		if n.Kind != "identifier" {
			break
		}

		owner := f.s.owner(n)
		if owner == nil || len(owner.changed[f.s.text(n)]) > 0 {
			break
		}

		if actual := f.argumentOrigin(owner, n); actual != nil {
			f = f.caller
			n = actual
			relation = "argument"

			continue
		}

		next := owner.values[f.s.text(n)]
		if next == nil || next.End > n.Start || next.Child("body") != nil || f.s.imports[next] != "" || next.Kind == "required_parameter" || next.Kind == "optional_parameter" {
			break
		}

		n = next
		relation = "definition"
	}

	return spans
}

func (x *fsTrace) linkOperands(c *report.TraceCause) {
	switch c.Reason {
	case "external_implementation":
		c.Unknowns = []string{"implementation", "return_value", "side_effects"}
	case "call_target", "call_effect", "module_target", "callback_target", "unverified_receiver", "method_target", "parameter_receiver":
		c.Unknowns = []string{"return_value", "side_effects"}
	case "multiple_descriptors", "descriptor_projection":
		c.Unknowns = []string{"descriptor_identity"}
	default:
		c.Unknowns = []string{"analysis"}
	}

	for j, spans := range x.operands {
		access := &x.tool.FileAccess[j]
		for _, span := range spans {
			relation := span.relationTo(c.Location, c.Via, access)
			for _, other := range c.OtherRoutes {
				if relation != "" {
					break
				}

				relation = span.relationTo(c.Location, other.Via, access)
			}

			if relation != "" {
				c.Links = append(c.Links, report.OperandLink{Access: j, Role: span.role, Relation: relation})
			}
		}
	}
}

func (span operandSpan) relationTo(ref report.SourceRef, route []report.SourceRef, access *report.FileAccess) string {
	depth := span.depth
	if len(access.Via) < depth || len(route) < depth {
		return ""
	}

	if len(route) > depth {
		ref = route[depth]
	}

	if ref.Path != span.path || span.start > ref.ByteStart || ref.ByteEnd > span.end || !slices.Equal(route[:depth], access.Via[:depth]) {
		return ""
	}

	if len(route) > depth {
		return "call_in_" + span.relation
	}

	return span.relation
}

// No direct edge does not establish independence. Keep a review obligation
// even when the unresolved call is outside the known path expressions.
func (x *fsTrace) fileUncertainty() string {
	for _, c := range x.tool.Causes {
		if len(c.Links) > 0 || slices.Contains(c.Unknowns, "descriptor_identity") || strings.HasPrefix(c.Reason, "path_") {
			return "unresolved_path_flow"
		}
	}

	return "unresolved_file_effect"
}

func (f *frame) argumentOrigin(owner *scope, n *jsNode) *jsNode {
	if f.caller == nil || len(f.direct) == 0 || owner.boundary != f.function || f.function == nil || len(f.caller.via) >= len(f.via) {
		return nil
	}

	params := jsArgs(f.function.Child("parameters"))
	if p := f.function.Child("parameter"); p != nil {
		params = []*jsNode{p}
	}

	for i, raw := range params {
		if i >= len(f.direct) {
			break
		}

		id, _ := parameterDefault(raw)
		if id != nil && id.Kind == "identifier" && f.s.text(id) == f.s.text(n) {
			return f.direct[i]
		}
	}

	return nil
}

// Expand only dense literals for positional evidence. No evaluation or
// callback dispatch relies on this syntactic approximation.
func operandArguments(args []*jsNode) []*jsNode {
	prefix := directArguments(args)
	if len(prefix) == len(args) {
		return args
	}

	out := slices.Clone(prefix)
	for _, arg := range args[len(prefix):] {
		if arg.Kind != "spread_element" {
			out = append(out, arg)
			continue
		}

		items, ok := literalSpread(arg)
		if !ok {
			return append(out, arg)
		}

		out = append(out, items...)
	}

	return out
}

func literalSpread(n *jsNode) ([]*jsNode, bool) {
	var array *jsNode

	for _, c := range n.Children {
		if c.Kind == "array" {
			array = c
		}
	}

	if array == nil {
		return nil, false
	}

	var result []*jsNode

	expect := true

	for _, c := range array.Children {
		switch c.Kind {
		case "[", "]", "comment":
			continue
		case "spread_element":
			return nil, false
		case ",":
			if expect {
				return nil, false
			}

			expect = true
		default:
			result = append(result, c)
			expect = false
		}
	}

	return result, true
}
