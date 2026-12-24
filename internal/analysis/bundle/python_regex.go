package bundle

import (
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/language"
)

// A successful decimal capture is an operand, but neither a fixed argument
// nor a trusted value. Keep the proof independent of taint and string data.
type regexFact struct {
	kind   regexKind
	groups uint16
}
type regexKind uint8

const (
	regexUnknown regexKind = iota
	regexModule
	regexSearch
	regexCompile
	regexPattern
	regexCompiled
	regexBoundSearch
	regexMatch
	regexGroup
	regexDigits
	regexNone
	regexOptional
)

func regexImport(module, symbol string) regexFact {
	if module != "re" {
		return regexFact{}
	}

	if symbol == "" {
		return regexFact{kind: regexModule}
	}

	return regexFact{kind: regexModule}.member(symbol)
}

func (r regexFact) member(name string) regexFact {
	switch r.kind {
	case regexModule:
		switch name {
		case "search", "fullmatch", "match":
			return regexFact{kind: regexSearch}
		case "compile":
			return regexFact{kind: regexCompile}
		}
	case regexCompiled:
		switch name {
		case "search", "fullmatch", "match":
			return regexFact{regexBoundSearch, r.groups}
		}
	case regexMatch:
		if name == "group" {
			return regexFact{regexGroup, r.groups}
		}
	}

	return regexFact{}
}

func (r regexFact) join(c regexFact) regexFact {
	if r.kind == c.kind {
		return regexFact{r.kind, r.groups & c.groups}
	}

	if r.numericOrNone() && c.numericOrNone() {
		return regexFact{kind: regexOptional}
	}

	return regexFact{}
}

func (r regexFact) numericOrNone() bool {
	return r.kind == regexNone || r.kind == regexDigits || r.kind == regexOptional
}

// Parse a strict subset of Python patterns. Reject extensions, alternation,
// nested or optional groups and ambiguous character classes. In particular
// never count escaped parentheses as opening another capture.
func decimalGroups(pattern string) uint16 {
	if len(pattern) > maxBundleConcatBytes {
		return 0
	}

	var (
		groups uint16
		slot   uint
	)

	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			i++
		case '[':
			if !strings.HasPrefix(pattern[i:], "[0-9]") {
				return 0
			}

			i += 4
		case ')', '|':
			return 0
		case '(':
			slot++
			if slot > 16 {
				return 0
			}

			end := strings.IndexByte(pattern[i:], ')')
			if end < 2 {
				return 0
			}

			body := pattern[i+1 : i+end]
			if strings.ContainsAny(body, "()|?") || strings.HasSuffix(body, "\\") {
				return 0
			}

			if strings.ContainsAny(strings.ReplaceAll(body, "[0-9]", ""), "[]") {
				return 0
			}

			if decimalBody(body) {
				groups |= 1 << (slot - 1)
			}

			i += end
			if i+1 < len(pattern) && strings.ContainsRune("?*{", rune(pattern[i+1])) {
				return 0
			}
		}
	}

	return groups
}

func decimalBody(body string) bool {
	tail, ok := strings.CutPrefix(body, `\d`)
	if !ok {
		tail, ok = strings.CutPrefix(body, "[0-9]")
	}

	if !ok {
		return false
	}

	if tail == "" || tail == "+" {
		return true
	}

	if len(tail) < 3 || tail[0] != '{' || tail[len(tail)-1] != '}' {
		return false
	}

	lower, upper, _ := strings.Cut(tail[1:len(tail)-1], ",")

	minimum, err := strconv.ParseUint(lower, 10, 32)
	if err != nil || minimum == 0 {
		return false
	}

	if upper == "" {
		return true
	}

	maximum, err := strconv.ParseUint(upper, 10, 32)

	return err == nil && maximum >= minimum
}

func regexIteration(n *bundleNode) regexFact {
	if n == nil || n.kind != nodeArray || len(n.children) == 0 {
		return regexFact{}
	}

	groups := ^uint16(0)

	for _, item := range n.children {
		if item == nil || item.kind != nodeLiteral || !item.known || item.spread {
			return regexFact{}
		}

		groups &= decimalGroups(item.text)
	}

	return regexFact{regexPattern, groups}
}

func (r regexFact) call(n *bundleNode, args []bundleValue) regexFact {
	if len(args) != len(n.argumentNames) {
		return regexFact{}
	}

	for _, name := range n.argumentNames {
		if name != "" {
			return regexFact{}
		}
	}

	switch r.kind {
	case regexSearch, regexCompile:
		if r.kind == regexCompile && len(args) != 1 || r.kind == regexSearch && len(args) != 2 {
			return regexFact{}
		}

		groups := args[0].regex.groups
		if args[0].known {
			groups = decimalGroups(args[0].text)
		} else if args[0].regex.kind != regexPattern && args[0].regex.kind != regexCompiled {
			return regexFact{}
		}

		if r.kind == regexCompile {
			return regexFact{regexCompiled, groups}
		}

		return regexFact{regexMatch, groups}
	case regexBoundSearch:
		if len(args) == 1 {
			return regexFact{regexMatch, r.groups}
		}
	case regexGroup:
		if len(args) == 1 && len(n.children) == 2 && n.children[1] != nil && n.children[1].groupIndex&r.groups != 0 {
			return regexFact{kind: regexDigits}
		}
	}

	return regexFact{}
}

func nonNullExit(p *bundleProgram, n *frontend.Node) string {
	test := n.Child(frontend.Test)

	body := n.List(frontend.Body)
	if len(body) == 0 || len(n.List(frontend.Orelse)) > 0 || test.Kind() != frontend.Compare || test.String(frontend.Op) != "is" {
		return ""
	}

	last := body[len(body)-1].Kind()
	if last != frontend.Return {
		return ""
	}

	left, right := test.Child(frontend.Left), test.Child(frontend.Right)
	if left.Kind() != frontend.Name || right.Kind() != frontend.Constant || p.unit.View.Text()[right.Start:right.End] != "None" {
		return ""
	}

	name := left.String(frontend.ID)

	for _, stmt := range body[:len(body)-1] {
		if stmt.Kind() != frontend.Assign || len(stmt.List(frontend.Targets)) != 1 {
			return ""
		}

		target := stmt.List(frontend.Targets)[0]
		if target.Kind() == frontend.Name && target.String(frontend.ID) == name || target.Kind() != frontend.Name && target.Kind() != frontend.Subscript && target.Kind() != frontend.Attribute {
			return ""
		}
	}

	return name
}

func (n *bundleNode) pythonConstant(raw string) {
	n.noneLiteral = raw == "None"
	if num, err := strconv.ParseUint(raw, 10, 8); err == nil && num > 0 && num <= 16 {
		n.groupIndex = 1 << (num - 1)
	}
}

func (b *bundleAnalysis) resolveRegexImport(p *bundleProgram, imp bundleImport) regexFact {
	if imp.module != "re" || b.resolveLocal(p.file, "re.py") != nil || b.resolveLocal(p.file, "re/__init__.py") != nil {
		return regexFact{}
	}

	return regexImport(imp.module, imp.symbol)
}

// Module methods may be replaced through an alias, including the shared
// compiler used by the convenience functions. Keep the uncertainty across
// captured files and do not assume import order prevents monkey-patching.
func regexMutation(name string) bool {
	switch name {
	case "__code__", "__defaults__", "__kwdefaults__", "group", "_compile", "_compiler", "_parser", "_cache", "_cache2", "__dict__", "__class__":
		return true
	}

	return regexImport("re", name).kind != regexUnknown
}

func (b *bundleAnalysis) observeRegexMutations(n *frontend.Node) {
	switch n.Kind() {
	case frontend.Name:
		switch n.String(frontend.ID) {
		case "setattr", "delattr", "exec", "eval", "globals", "locals", "vars":
			b.regexChanged = true
		}
	case frontend.Attribute:
		switch n.String(frontend.Attr) {
		case "__globals__", "__dict__", "__setattr__", "__delattr__", "modules", "_cache", "_cache2", "patch":
			b.regexChanged = true
		}
	}
}

func (b *bundleAnalysis) regexResult(p *bundleProgram, n *bundleNode, callee bundleValue, args []bundleValue, result *bundleValue) {
	if p.language != language.Python || b.regexChanged {
		return
	}

	for _, a := range args {
		if a.exposesRegex() {
			b.regexChanged = true
			return
		}
	}

	result.regex = callee.regex.call(n, args)
}

// Escape is a may-property. Unlike decimal capture proofs it survives
// aggregation into containers and joins with unrelated values.
func (v bundleValue) exposesRegex() bool {
	return v.containsRegexBinding || v.regex.kind == regexModule || v.regex.kind == regexSearch || v.regex.kind == regexCompile
}
