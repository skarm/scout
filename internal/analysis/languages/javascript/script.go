package javascript

import (
	"context"
	"errors"
	"maps"
	"strings"

	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/languages/literals"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

type scriptCheck struct {
	id    string
	facts check.LanguageFacts
}

type scriptValue struct {
	tlsDisabled                 *scriptsyntax.Node
	secret                      *scriptsyntax.Node
	name, text                  string
	shellAbsent                 bool // known object without a shell property
	tlsAbsent                   bool // known object without a rejectUnauthorized property
	known, dynamic              bool
	shell                       bool
	platformCondition           bool
	stringValue                 bool
	primitive                   bool // number, boolean, null or undefined; never an object coercion
	valueType                   scriptType
	projected, unresolvedSource bool
}
type scriptType uint8

const (
	scriptUnknown scriptType = iota
	scriptNonString
	scriptPromiseResponse
	scriptResponse
	scriptPromiseText
	scriptSequence
	scriptArray
)

type scriptScope struct {
	values map[string]scriptValue
	parent *scriptScope
}

const (
	maxScriptOperations = 50000
	maxScriptDepth      = 64
	maxScopeBindings    = 1024
	maxStringBytes      = 16384
)

type scriptWalk struct {
	arrays     map[string]bool
	thrown     *scriptValue
	emitted    map[scriptSite]bool
	ctx        context.Context
	unit       document.Unit
	facts      *check.FileLanguageFacts
	operations int
	err        error
	limited    bool
}

func Collect(ctx context.Context, doc document.File, facts *check.FileLanguageFacts) {
	ids := scriptRuleIDs()
	selected := false

	for _, id := range ids {
		selected = selected || facts.Rules[id] != nil
	}

	if !selected {
		return
	}

	w := scriptWalk{ctx: ctx, facts: facts, operations: maxScriptOperations}

	for _, unit := range doc.Units() {
		tree, ok := unit.Tree.(scriptsyntax.Tree)
		if !ok || tree.Root == nil {
			continue
		}

		w.unit = unit
		w.statement(tree.Root, newScriptScope(nil), 0)

		if w.err != nil {
			break
		}
	}

	if err := ctx.Err(); err != nil {
		w.err = errors.Join(w.err, err)
	}

	for _, id := range ids {
		if f := facts.Rules[id]; f != nil {
			f.FinishFlow(w.err, w.limited)
		}
	}
}

func (a scriptCheck) Rule() report.Rule {
	title, category := "", ""
	version := "1"

	switch a.id {
	case ruleJS001:
		title, category = "JavaScript constructs a shell command", report.CategoryProcessExecution
		version = "3"
	case ruleJS002:
		title, category = "JavaScript evaluates code dynamically", report.CategoryDynamicExecution
	case ruleJS003:
		title, category = "Credential material reaches a JavaScript network API", report.CategoryCredentialEgress
	case ruleJS004:
		title, category = "Dynamically constructed SQL reaches a JavaScript query API", report.CategorySQLInjection
	case ruleJS005:
		title, category = "JavaScript reads a sensitive credential path", report.CategoryCredentialAccess
	case ruleJS006:
		title, category = "JavaScript disables TLS certificate verification", report.CategoryInsecureTransport
	}

	return report.Rule{
		ID:          a.id,
		Version:     version,
		Title:       title,
		Description: title,
		Severity:    report.High,
		Category:    category,
		Method:      "javascript-typescript-tree-sitter-flow",
		Limitation:  "Bounded JavaScript/TypeScript syntax, lexical import aliases, local assignments and selected API models. No execution, package resolution, general type analysis or cross-file flow. Query methods are syntactic SQL-shaped sinks; legitimate administration/authentication can match. Unsupported syntax and exhausted budgets remain gaps.",
	}
}

func (scriptCheck) AppliesTo(f document.File) bool {
	for _, u := range f.Units() {
		if u.Language == language.JavaScript || u.Language == language.TypeScript {
			return true
		}
	}

	return false
}

func (a scriptCheck) WithLanguageFacts(facts check.LanguageFacts) analyzer { a.facts = facts; return a }

func (a scriptCheck) Find(ctx context.Context, f document.File, budget int) (result, error) {
	if a.facts != nil {
		return a.facts.Result(f, a.id, budget)
	}

	facts := check.NewFileLanguageFacts(map[string]int{a.id: budget})
	Collect(ctx, f, facts)

	return facts.Rules[a.id].Result(budget)
}

func newScriptScope(parent *scriptScope) *scriptScope {
	return &scriptScope{values: map[string]scriptValue{}, parent: parent}
}

func (s *scriptScope) get(name string) (scriptValue, bool) {
	for p := s; p != nil; p = p.parent {
		if v, ok := p.values[name]; ok {
			return v, true
		}
	}

	return scriptValue{}, false
}

func (s *scriptScope) set(name string, v scriptValue, declare bool) bool {
	if !declare {
		for p := s; p != nil; p = p.parent {
			if _, ok := p.values[name]; ok {
				p.values[name] = v
				return true
			}
		}
	}

	// An assignment to an unbound name also consumes a local slot.
	if _, exists := s.values[name]; !exists && len(s.values) >= maxScopeBindings {
		return false
	}

	s.values[name] = v

	return true
}

func (w *scriptWalk) cloneScope(s *scriptScope) *scriptScope {
	if s == nil || !w.chargeOperations(0, len(s.values)+1) {
		return nil
	}

	parent := w.cloneScope(s.parent)
	if w.err != nil {
		return nil
	}

	return &scriptScope{parent: parent, values: maps.Clone(s.values)}
}

func (w *scriptWalk) charge(depth int) bool {
	return w.chargeOperations(depth, 1)
}

func (w *scriptWalk) chargeOperations(depth, units int) bool {
	if w.err != nil {
		return false
	}

	if units < 0 {
		w.err = errors.New("invalid script operation charge")
		return false
	}

	w.operations -= units
	if depth > maxScriptDepth || w.operations < 0 {
		w.err = errors.New("script analysis budget exceeded")
	} else {
		w.err = check.Consume(w.ctx, uint64(units))
	}

	return w.err == nil
}

func (w *scriptWalk) text(n *scriptsyntax.Node) string {
	if n == nil || n.Start < 0 || n.End > len(w.unit.View.Text()) || n.Start > n.End {
		return ""
	}

	value, err := scriptsyntax.IdentifierText(n.Kind, w.unit.View.Text()[n.Start:n.End])
	if err != nil {
		w.err = err
	}

	return value
}

func (w *scriptWalk) emit(id string, n, origin *scriptsyntax.Node, signals ...string) {
	f := w.facts.Rules[id]
	if f == nil || f.Done() || n == nil || n.Invalid {
		return
	}

	span, err := w.unit.View.Original(source.Span{Start: n.Start, End: n.End})
	if err != nil {
		w.err = errors.New("script evidence mapping failed")
		return
	}

	m := match{Start: span.Start, End: span.End, ContextSignals: signals}
	if origin != nil {
		at, err := w.unit.View.Original(source.Span{Start: origin.Start, End: origin.End})
		if err != nil {
			w.err = errors.New("script flow mapping failed")
			return
		}

		m.Trace = []trace{{Role: report.TraceSource, Start: at.Start, End: at.End}, {
			Role:  report.TraceSink,
			Start: span.Start,
			End:   span.End,
		}}
	}

	site := scriptSite{id, n}

	if w.emitted == nil {
		w.emitted = map[scriptSite]bool{}
	}

	if !w.emitted[site] {
		w.emitted[site] = true

		f.Add(m)
	}
}

func (w *scriptWalk) statement(n *scriptsyntax.Node, s *scriptScope, depth int) bool {
	if n == nil || !w.charge(depth) {
		return false
	}

	switch n.Kind {
	case scriptsyntax.KindProgram, scriptsyntax.KindStatementBlock:
		local := newScriptScope(s)
		w.predeclare(n, local)

		for _, c := range n.Children {
			if !w.statement(c, local, depth+1) {
				return false
			}
		}
	case scriptsyntax.KindImportStatement:
		w.importStatement(n, s)
	case scriptsyntax.KindLexicalDeclaration, scriptsyntax.KindVariableDeclaration:
		for _, c := range n.Children {
			if c.Kind == scriptsyntax.KindVariableDeclarator {
				w.declare(c, s, depth)
			}
		}
	case scriptsyntax.KindFunctionDeclaration, scriptsyntax.KindGeneratorFunctionDeclaration:
		w.function(n, s, depth+1)
	case scriptsyntax.KindReturnStatement, scriptsyntax.KindThrowStatement:
		for _, c := range n.Children {
			v := w.expr(c, s, depth+1)
			if n.Kind == scriptsyntax.KindThrowStatement && w.thrown != nil {
				*w.thrown = joinScriptValues(*w.thrown, v)
			}
		}

		return false
	case scriptsyntax.KindIfStatement:
		w.expr(n.Child(scriptsyntax.FieldCondition), s, depth+1)

		left, right := w.cloneScope(s), w.cloneScope(s)
		if w.err != nil {
			return false
		}

		w.statement(n.Child(scriptsyntax.FieldConsequence), left, depth+1)

		if alt := n.Child(scriptsyntax.FieldAlternative); alt != nil {
			w.statement(alt, right, depth+1)
		}

		w.joinScopes(s, left, right)
	case scriptsyntax.KindExpressionStatement:
		for _, c := range n.Children {
			w.expr(c, s, depth+1)
		}
	case scriptsyntax.KindExportStatement:
		for _, c := range n.Children {
			w.statement(c, s, depth+1)
		}
	default:
		w.expr(n, s, depth+1)
	}

	return true
}

func (w *scriptWalk) predeclare(n *scriptsyntax.Node, s *scriptScope) {
	if !w.chargeOperations(0, len(n.Children)) {
		return
	}

	for _, c := range n.Children {
		switch c.Kind {
		case scriptsyntax.KindFunctionDeclaration, scriptsyntax.KindGeneratorFunctionDeclaration, scriptsyntax.KindClassDeclaration, scriptsyntax.KindVariableDeclarator:
			target := c.Child(scriptsyntax.FieldName)
			if target != nil && target.Kind == scriptsyntax.KindArrayPattern {
				w.bindElements(target, scriptValue{}, s, 0, true)
			} else {
				w.bind(target, scriptValue{}, s, true)
			}
		case scriptsyntax.KindLexicalDeclaration, scriptsyntax.KindVariableDeclaration, scriptsyntax.KindExportStatement:
			w.predeclare(c, s)
		}

		if w.err != nil {
			return
		}
	}
}

func (w *scriptWalk) function(n *scriptsyntax.Node, s *scriptScope, depth int) {
	outer := w.thrown

	w.thrown = nil
	defer func() { w.thrown = outer }()

	local := newScriptScope(w.cloneScope(s))
	if w.err != nil {
		return
	}

	// A named function expression binds its own name only inside the function.
	if n.Kind == scriptsyntax.KindFunctionExpression || n.Kind == scriptsyntax.KindGeneratorFunction {
		w.bind(n.Child(scriptsyntax.FieldName), scriptValue{}, local, true)
	}

	params := n.Child(scriptsyntax.FieldParameters)
	if params != nil && w.chargeOperations(0, len(params.Children)) {
		for _, p := range params.Children {
			w.bind(p, scriptValue{}, local, true)
		}
	}

	w.bind(n.Child(scriptsyntax.FieldParameter), scriptValue{}, local, true)

	body := n.Child(scriptsyntax.FieldBody)
	if body != nil && body.Kind == scriptsyntax.KindStatementBlock {
		w.statement(body, local, depth+1)
	} else {
		w.expr(body, local, depth+1)
	}
}

func (w *scriptWalk) joinScopes(dst, left, right *scriptScope) {
	for dst != nil && left != nil && right != nil {
		if !w.chargeOperations(0, len(dst.values)+1) {
			return
		}

		for k := range dst.values {
			a, b := left.values[k], right.values[k]
			if a.name != b.name && (scriptNetwork(a.name) || scriptNetwork(b.name) || scriptShellCall(a.name, nil) || scriptShellCall(b.name, nil)) {
				w.limited = true
			}

			dst.values[k] = joinScriptValues(a, b)
		}

		dst, left, right = dst.parent, left.parent, right.parent
	}
}

func joinScriptValues(a, b scriptValue) scriptValue {
	v := scriptValue{secret: a.secret, dynamic: a.dynamic || b.dynamic, shell: a.shell || b.shell, primitive: a.primitive && b.primitive}
	v.shellAbsent = a.shellAbsent && b.shellAbsent
	v.tlsAbsent = a.tlsAbsent && b.tlsAbsent
	v.platformCondition = a.platformCondition || b.platformCondition
	v.projected = a.projected || b.projected
	v.unresolvedSource = a.unresolvedSource || b.unresolvedSource

	if v.secret == nil {
		v.secret = b.secret
	}

	if a.name == b.name {
		v.name = a.name
	}

	if a.valueType == b.valueType {
		v.valueType = a.valueType
	}

	v.stringValue = a.stringValue && b.stringValue
	if a.known && b.known && a.text == b.text && a.valueType == b.valueType && a.stringValue == b.stringValue {
		v.known = true
		v.text = a.text
	}

	return v
}

func (w *scriptWalk) bind(n *scriptsyntax.Node, v scriptValue, s *scriptScope, declare bool) {
	if n == nil || w.err != nil {
		return
	}

	switch n.Kind {
	case scriptsyntax.KindIdentifier, scriptsyntax.KindShorthandPropertyIdentifierPattern:
		if !s.set(w.text(n), v, declare) {
			w.err = errors.New("script binding limit")
		}
	case scriptsyntax.KindObjectPattern:
		w.bindObject(n, v, s, declare)
	case scriptsyntax.KindArrayPattern:
		w.shadowPattern(n, s, declare, 0)
	case scriptsyntax.KindRequiredParameter, scriptsyntax.KindOptionalParameter, scriptsyntax.KindAssignmentPattern, scriptsyntax.KindRestPattern:
		if pattern := n.Child(scriptsyntax.FieldPattern); pattern != nil && pattern.Kind == scriptsyntax.KindArrayPattern {
			w.bindElements(pattern, v, s, 0, declare)
			return
		}

		if !w.chargeOperations(0, len(n.Children)) {
			return
		}

		for _, c := range n.Children {
			if c.Field == scriptsyntax.FieldPattern || c.Field == scriptsyntax.FieldLeft || c.Kind == scriptsyntax.KindIdentifier || c.Kind == scriptsyntax.KindArrayPattern || c.Kind == scriptsyntax.KindObjectPattern {
				w.bind(c, v, s, declare)
				break
			}
		}
	}
}

// Unsupported value projections still introduce local names. Keeping those
// names unknown prevents an accidental fallback to a global API model.
func (w *scriptWalk) shadowPattern(n *scriptsyntax.Node, s *scriptScope, declare bool, depth int) {
	if n == nil || !w.charge(depth) {
		return
	}

	w.limited = true

	switch n.Kind {
	case scriptsyntax.KindIdentifier, scriptsyntax.KindShorthandPropertyIdentifierPattern:
		w.bind(n, scriptValue{}, s, declare)
	case scriptsyntax.KindPairPattern:
		w.shadowPattern(n.Child(scriptsyntax.FieldValue), s, declare, depth+1)
	case scriptsyntax.KindAssignmentPattern, scriptsyntax.KindObjectAssignmentPattern:
		w.shadowPattern(n.Child(scriptsyntax.FieldLeft), s, declare, depth+1)
	case scriptsyntax.KindObjectPattern, scriptsyntax.KindArrayPattern, scriptsyntax.KindRestPattern:
		for _, child := range n.Children {
			w.shadowPattern(child, s, declare, depth+1)
		}
	}
}

func (w *scriptWalk) patternProperty(value scriptValue, key *scriptsyntax.Node) scriptValue {
	name := w.text(key)
	if decoded, ok := scriptLiteral(name); ok {
		name = decoded
	}

	property := scriptValue{name: value.name + "." + name, projected: value.projected || value.unresolvedSource}
	if value.name == "process.env" && literals.SensitiveName(name) {
		property.secret = key
	}

	return property
}

func (w *scriptWalk) importStatement(n *scriptsyntax.Node, s *scriptScope) {
	module, ok := scriptLiteral(w.text(n.Child(scriptsyntax.FieldSource)))
	if !ok {
		return
	}

	module = strings.TrimPrefix(module, "node:")

	var walk func(*scriptsyntax.Node)

	walk = func(n *scriptsyntax.Node) {
		switch n.Kind {
		case scriptsyntax.KindImportSpecifier:
			name := n.Child(scriptsyntax.FieldName)

			alias := n.Child(scriptsyntax.FieldAlias)
			if alias == nil {
				alias = name
			}

			imported := module
			if member := w.text(name); member != "default" {
				imported += "." + member
			}

			w.bind(alias, scriptValue{name: imported}, s, true)

			return
		case scriptsyntax.KindNamespaceImport:
			for _, c := range n.Children {
				if c.Kind == scriptsyntax.KindIdentifier {
					w.bind(c, scriptValue{name: module}, s, true)
				}
			}

			return
		case scriptsyntax.KindImportClause:
			for _, c := range n.Children {
				if c.Kind == scriptsyntax.KindIdentifier {
					w.bind(c, scriptValue{name: module}, s, true)
				} else {
					walk(c)
				}
			}

			return
		}

		for _, c := range n.Children {
			walk(c)
		}
	}
	for _, c := range n.Children {
		if c.Kind == scriptsyntax.KindImportClause {
			walk(c)
		}
	}
}

func (w *scriptWalk) declare(c *scriptsyntax.Node, s *scriptScope, depth int) {
	target, value := c.Child(scriptsyntax.FieldName), c.Child(scriptsyntax.FieldValue)

	v := w.expr(value, s, depth+1)
	if target != nil && target.Kind == scriptsyntax.KindArrayPattern && v.valueType == scriptSequence {
		w.bindElements(target, v, s, depth+1, true)
	} else {
		w.bind(target, v, s, true)
	}
}

func (w *scriptWalk) bindObject(n *scriptsyntax.Node, v scriptValue, s *scriptScope, declare bool) {
	if !w.chargeOperations(0, len(n.Children)) {
		return
	}

	for _, c := range n.Children {
		if c.Kind == scriptsyntax.KindShorthandPropertyIdentifierPattern {
			w.bind(c, w.patternProperty(v, c), s, declare)
		}

		if c.Kind == scriptsyntax.KindPairPattern {
			w.bind(c.Child(scriptsyntax.FieldValue), w.patternProperty(v, c.Child(scriptsyntax.FieldKey)), s, declare)
		}

		if c.Kind == scriptsyntax.KindObjectAssignmentPattern {
			left, right := c.Child(scriptsyntax.FieldLeft), c.Child(scriptsyntax.FieldRight)
			if left != nil && right != nil && (right.Kind == scriptsyntax.KindNumber || right.Kind == scriptsyntax.KindString || emptyArray(right)) {
				prop := w.patternProperty(v, left)
				w.bind(left, joinScriptValues(prop, w.expr(right, s, 1)), s, declare)

				continue
			}
		}

		if c.Kind == scriptsyntax.KindRestPattern || c.Kind == scriptsyntax.KindObjectAssignmentPattern {
			w.shadowPattern(c, s, declare, 0)
		}
	}
}
