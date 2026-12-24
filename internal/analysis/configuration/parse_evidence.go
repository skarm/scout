package configuration

import "github.com/skarm/scout/report"

const maxParseEvidence = 128

func (f *frame) observeParse(n *jsNode) {
	if n == nil || n.Kind != "if_statement" || !f.s.step() {
		return
	}

	test := n.Child("condition")

	call, negative := f.s.parseTest(test)
	if call == nil {
		return
	}

	args := jsArgs(call.Child("arguments"))
	if len(args) == 0 || args[0].Kind == "spread_element" {
		return
	}

	schema := call.Child("function").Child("object")
	if schema == nil {
		return
	}

	tool := f.x.tool

	ref := f.s.ref(test)
	for _, old := range tool.Parses {
		if old.Test == ref {
			return
		}
	}

	if len(tool.Parses) >= maxParseEvidence {
		f.x.limited = true
		return
	}

	entry := report.ParseEvidence{PossiblyModified: f.s.overridden(readExpression(call), "success"), Location: f.s.ref(call), Schema: f.s.ref(schema), Value: f.s.ref(args[0]), Test: ref, Success: f.parseBranch(n.Child("consequence")), Error: f.parseBranch(n.Child("alternative"))}
	if negative {
		entry.Success, entry.Error = entry.Error, entry.Success
	}

	tool.Parses = append(tool.Parses, entry)
}

func (f *frame) parseBranch(n *jsNode) *report.SourceRef {
	if n == nil {
		return nil
	}

	ref := f.s.ref(n)

	return &ref
}

func (s *script) parseTest(test *jsNode) (*jsNode, bool) {
	expr := readExpression(test)

	negative := expr != nil && expr.Kind == "unary_expression" && s.text(expr.Child("operator")) == "!"
	if negative {
		expr = readExpression(expr.Child("argument"))
	}

	if expr == nil || expr.Kind != "member_expression" || s.text(expr.Child("property")) != "success" {
		return nil, false
	}

	obj := expr.Child("object")
	if obj == nil || obj.Kind != "identifier" {
		return nil, false
	}

	owner := s.owner(obj)

	name := s.text(obj)
	if owner == nil || len(owner.changed[name]) != 0 || s.directSuccessWrite() {
		return nil, false
	}

	call := readExpression(owner.values[name])
	if call == nil || call.End > test.Start || call.Kind != "call_expression" {
		return nil, false
	}

	fn := call.Child("function")
	if fn == nil || fn.Kind != "member_expression" || s.text(fn.Child("property")) != "safeParse" {
		return nil, false
	}

	return call, negative
}

func (s *script) directSuccessWrite() bool {
	s.indexMutations()
	return s.mutations["success"] || s.mutations["*"]
}
