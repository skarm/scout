package bundle

import (
	"errors"
	"go/ast"
	"go/token"
	"path"
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/languages/literals"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/markdown"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/internal/syntax/source"
)

const (
	maxBundleProjectionDepth = 64
)

const (
	nodePair          = "property"
	nodeTemplate      = "template"
	nodeSpread        = "spread"
	nodeIteration     = "iteration"
	nodeArray         = "array-value"
	nodeObject        = "object-value"
	nodeReturn        = "return"
	nodeName          = "name"
	nodeLiteral       = "literal"
	nodeFunction      = "function-value"
	nodeImport        = "import-value"
	nodeAssign        = "assign"
	nodeAssignGroup   = "parallel-assign"
	nodeDeclare       = "declare-if-absent"
	nodeMutate        = "compound-write"
	nodePathJoin      = "path-join"
	nodeNumericIndex  = "numericIndex"
	nodeIndex         = "index"
	nodeMember        = "member"
	nodeCall          = "call"
	nodeConstruct     = "construct"
	nodeConcat        = "concat"
	nodeLogical       = "logical"
	nodeScalar        = "scalar-result"
	nodePythonCompare = "python-comparison"
	nodeBranch        = "branch"
	nodeGuard         = "guard"
	nodeTry           = "try-block"
	nodeFields        = "class-fields"
	nodeCaught        = "caught"
	nodeThrow         = "throw"
	nodeAggregate     = "aggregate"
	nodeScope         = "lexical-scope"
	nodeSequence      = "sequence"
	nodeStatement     = "expression-statement"
	nodeResolver      = "resolver-value"
	nodeAddress       = "address-value"
	nodeWrite         = "member-write"
	nodeAwait         = "await-value"
)

type bundleNode struct {
	groupIndex                       uint16
	noneLiteral                      bool
	mutableList                      bool
	record                           *pyRecord
	trueLiteral, boolLiteral, spread bool
	kind, name, text                 string
	literalPrefix                    string
	known                            bool
	credential                       bool
	span                             source.Span
	children                         []*bundleNode
	function                         *bundleFunction
	imported                         bundleImport
	locals                           map[string]bool
	globalWrite                      bool
	directStatement                  bool
	isolated                         bool // Class body bindings do not escape into the enclosing frame.
	comprehension                    bool
	rebind                           bool
	valueFirst                       bool // Python plain member assignment evaluates the RHS first.
	pattern                          *scriptsyntax.Node
	methods                          *classMembers
	loop, keys                       bool
	alternatives                     bool
	initializer                      *bundleFunction
	catch, handlesThrow              bool
	raised                           bool
	unpack                           []string
	argumentNames                    []string // Python call arguments: empty=positional, *=unresolved expansion.
}
type bundleImport struct {
	module, symbol string
	defaultImport  bool
	local          bool
}
type bundleFunction struct {
	references map[string]bool
	program    *bundleProgram
	locals     map[string]bool
	defaults   map[int]*bundleNode
	patterns   map[int]*scriptsyntax.Node
	python     *bundlePythonParameters
	name       string
	self       string
	params     []string
	body       []*bundleNode
	decorated  bool
	async      bool
	getter     bool
	exported   bool
	rest       bool
	nested     bool
}
type bundlePythonParameters struct {
	positionalOnly, positional int
	required                   []bool
}
type bundleProgram struct {
	forwarding                map[string]bundleImport
	forwardingActive          map[bundleImport]bool
	commonReplaced            bool
	common                    *bundleValue
	file, language, pkg       string
	unit                      document.Unit
	imports                   map[string]bundleImport
	functions                 map[string]*bundleFunction
	exports                   map[string]string
	declared                  map[string]bool
	body                      []*bundleNode
	buildingFunction          int
	scriptScopes              []map[string]bool
	globals                   map[string]bundleValue
	initialized, initializing bool
	failed                    bool
	embedded                  bool
}

func (b *bundleAnalysis) buildPrograms(d document.File) {
	for _, u := range d.Units() {
		if u.Origin != "file" && u.Origin != markdown.FencedCode && u.Origin != markdown.IndentedCode {
			continue
		}

		p := &bundleProgram{
			file:      d.Artifact().Metadata().Path,
			language:  u.Language,
			unit:      u,
			imports:   map[string]bundleImport{},
			functions: map[string]*bundleFunction{},
			exports:   map[string]string{},
			embedded:  u.Origin != "file",
		}
		switch t := u.Tree.(type) {
		case parse.PythonTree:
			if t.Root == nil {
				continue
			}

			p.body = b.pythonNodes(p, t.Root.List(frontend.Body), 0)
		case scriptsyntax.Tree:
			if t.Root == nil {
				continue
			}

			p.declared = map[string]bool{}
			b.scriptFunctionLocals(p, t.Root.Children, p.declared, true, 0)
			p.body = b.scriptNodes(p, t.Root.Children, 0)
		case parse.GoTree:
			if t.Tree == nil {
				continue
			}

			b.buildGo(p, t)
		default:
			continue
		}

		b.markIntentStatements(p)

		if p.embedded {
			// A fence is an independent program, not an importable module or
			// an implicit part of nearby source files' Go packages.
			b.embedded = append(b.embedded, p)
		} else {
			b.programs[p.file] = p
		}
	}
}

func (b *bundleAnalysis) newNode(p *bundleProgram, start, end int) *bundleNode {
	if !b.step() || end <= start {
		return nil
	}

	s, e := p.unit.View.Original(source.Span{Start: start, End: end})
	if e != nil {
		return nil
	}

	return &bundleNode{kind: nodeAggregate, span: s}
}

func (b *bundleAnalysis) pythonNodes(p *bundleProgram, nodes []*frontend.Node, depth int) []*bundleNode {
	var out []*bundleNode

	for _, n := range nodes {
		if v := b.pythonNode(p, n, depth+1); v != nil {
			out = append(out, v)
		}
	}

	return out
}

// Preserve positions for literal string keys. For unpacking, computed
// keys or sensitive keys, retain the aggregate analysis of every operand.
// Decide before projecting any value so a fallback cannot replay its effects.
func (b *bundleAnalysis) pythonDictionary(p *bundleProgram, n *frontend.Node, out *bundleNode, depth int) *bundleNode {
	keys, values := n.List(frontend.Keys), n.List(frontend.Values)
	if len(keys) == len(values) {
		for _, key := range keys {
			if key.Kind() != frontend.Constant {
				break
			}

			k := b.pythonNode(p, key, depth+1)
			if k == nil || !k.known || k.text == "" || k.credential {
				break
			}

			out.children = append(out.children, &bundleNode{kind: nodePair, span: k.span, name: k.text})
		}

		if len(out.children) == len(keys) {
			out.kind = nodeObject
			for i, pair := range out.children {
				pair.children = []*bundleNode{b.pythonNode(p, values[i], depth+1)}
			}

			return out
		}
	}

	out.children = b.pythonNodes(p, n.Children(), depth+1)

	return out
}

func (b *bundleAnalysis) pythonNode(p *bundleProgram, n *frontend.Node, depth int) *bundleNode {
	if depth > maxBundleProjectionDepth {
		b.gap = errors.New("python bundle projection depth limit")
		return nil
	}

	if n == nil {
		return nil
	}

	out := b.newNode(p, n.Start, n.End)
	if out == nil {
		return nil
	}

	b.observeRegexMutations(n)

	child := func(n *frontend.Node) *bundleNode { return b.pythonNode(p, n, depth+1) }
	switch n.Kind() {
	case frontend.FunctionDef, frontend.AsyncFunctionDef:
		if p.buildingFunction > 0 {
			b.gap = errors.New("nested Python bundle functions are unresolved")
			return nil
		}

		fn := &bundleFunction{decorated: len(n.List(frontend.DecoratorList)) > 0, program: p, name: n.String(frontend.FieldName), exported: true, locals: map[string]bool{}}

		if pythonParameters(fn, n.Child(frontend.Args)) {
			b.gap = errors.New("dynamic Python parameter defaults are unresolved")
		}

		b.pythonFunctionLocals(n.List(frontend.Body), fn.locals)

		p.buildingFunction++
		fn.body = b.pythonNodes(p, n.List(frontend.Body), depth+1)
		p.buildingFunction--
		b.archiveLoops(p, fn, n.List(frontend.Body))

		// Definitions bind when reached. Keep each function identity separately
		// so an earlier alias survives a later definition with the same name.
		name := fn.name
		fn.name = "*python-function@" + strconv.Itoa(n.Start) + "*"
		p.functions[fn.name] = fn
		out.kind, out.name = nodeAssign, name
		out.children = []*bundleNode{{kind: nodeFunction, function: fn}}

		return out
	case frontend.ClassDef:
		// Class bodies execute in a separate namespace. Keep method observations,
		// without introducing their names into the enclosing module's bindings.
		body := b.pythonNodes(p, n.List(frontend.Body), depth+1)
		out.kind, out.name = nodeAssign, n.String(frontend.FieldName)
		expressions := b.pythonNodes(p, n.List(frontend.DecoratorList), depth+1)
		expressions = append(expressions, b.pythonNodes(p, n.List(frontend.Bases), depth+1)...)
		expressions = append(expressions, b.pythonNodes(p, n.List(frontend.Keywords), depth+1)...)
		expressions = append(expressions, &bundleNode{kind: nodeScope, isolated: true, children: body})
		out.children = []*bundleNode{{kind: nodeSequence, children: expressions, record: pythonRecord(n)}}

		return out
	case frontend.Import, frontend.ImportFrom:
		return b.pythonImports(n, out)
	case frontend.Name:
		out.kind, out.name = nodeName, n.String(frontend.ID)
	case frontend.JoinedStr:
		out.kind = nodeTemplate
		out.children = b.pythonNodes(p, n.List(frontend.Values), depth+1)
		raw := p.unit.View.Text()[n.Start:n.End]
		out.text = templateOrigin(raw)
		out.literalPrefix = pythonTemplatePrefix(raw)
	case frontend.Constant:
		out.pythonConstant(p.unit.View.Text()[n.Start:n.End])
		out.kind = nodeLiteral
		out.trueLiteral, out.boolLiteral = n.Field(frontend.FieldValue).Boolean()
		out.text, out.known = n.Field(frontend.FieldValue).Text()

		return b.literalNode(out)
	case frontend.Dict:
		return b.pythonDictionary(p, n, out, depth)
	case frontend.Starred:
		inner := child(n.Child(frontend.FieldValue))
		if inner != nil {
			inner.spread = true
		}

		return inner
	case frontend.List, frontend.Tuple:
		out.mutableList = n.Kind() == frontend.List

		out.kind = nodeArray
		out.children = b.pythonNodes(p, n.List(frontend.Elts), depth+1)
	case frontend.Attribute:
		out.kind, out.name = nodeMember, n.String(frontend.Attr)
		out.children = []*bundleNode{child(n.Child(frontend.FieldValue))}
	case frontend.Subscript:
		out.kind = nodeIndex
		out.children = []*bundleNode{child(n.Child(frontend.FieldValue)), child(n.Child(frontend.Slice))}
	case frontend.Call:
		out.kind = nodeCall
		out.children = append(out.children, child(n.Child(frontend.Func)))
		b.pythonCallArguments(p, n, out, depth)
	case frontend.Raise:
		out.kind = nodeThrow

		exc := child(n.Child(frontend.FieldValue))
		if exc != nil && exc.kind == nodeCall {
			exc.raised = true
			if len(exc.children) > 0 && exc.children[0] != nil && exc.children[0].kind == nodeName {
				out.name = exc.children[0].name
			}
		}

		out.children = []*bundleNode{exc}
	case frontend.Return:
		out.kind = nodeReturn
		out.children = []*bundleNode{child(n.Child(frontend.FieldValue))}
	case frontend.Expr:
		out.kind = nodeStatement
		out.children = []*bundleNode{child(n.Child(frontend.FieldValue))}
	case frontend.Assign, frontend.AnnAssign, frontend.NamedExpr, frontend.AugAssign:
		return b.pythonAssignment(p, n, out, depth)
	case frontend.Global, frontend.Nonlocal:
		out.kind, out.globalWrite = nodeAssign, true
	case frontend.Delete:
		// Deletion can invalidate a binding or a class method across frames.
		// Retain observations in target expressions, then stop unsupported state.
		out.kind, out.globalWrite = nodeAssign, true
		out.children = []*bundleNode{{kind: nodeAggregate, children: b.pythonNodes(p, n.List(frontend.Targets), depth+1)}}
	default:
		return b.pythonExpression(p, n, out, depth, child)
	}

	return out
}

func (b *bundleAnalysis) pythonExpression(p *bundleProgram, n *frontend.Node, out *bundleNode, depth int, child func(*frontend.Node) *bundleNode) *bundleNode {
	switch n.Kind() {
	case frontend.ListComp, frontend.SetComp, frontend.DictComp, frontend.GeneratorExp:
		return b.pythonComprehension(p, n, out, depth, child)
	case frontend.WithItem:
		return b.pythonBinding(n.Child(frontend.OptionalVars), child(n.Child(frontend.ContextExpr)))
	case frontend.ExceptHandler:
		out.kind = nodeScope
		out.catch = true
		out.children = []*bundleNode{child(n.Child(frontend.Test)), {kind: nodeAssign, name: n.String(frontend.FieldName), children: []*bundleNode{{kind: nodeCaught}}}}
		out.children = append(out.children, b.pythonNodes(p, n.List(frontend.Body), depth+1)...)
	case frontend.For, frontend.AsyncFor:
		out.kind, out.loop = nodeBranch, true
		iter := &bundleNode{kind: nodeIteration, children: []*bundleNode{child(n.Child(frontend.Iter))}}
		out.children = []*bundleNode{b.pythonBinding(n.Child(frontend.Target), iter)}
		out.children = append(out.children, b.pythonNodes(p, n.List(frontend.Body), depth+1)...)
		out.children = append(out.children, b.pythonNodes(p, n.List(frontend.Orelse), depth+1)...)
	case frontend.Try, frontend.TryStar:
		out.kind = nodeTry
		out.children = []*bundleNode{
			{kind: nodeScope, children: b.pythonNodes(p, n.List(frontend.Body), depth+1)},
			{kind: nodeBranch, children: b.pythonNodes(p, n.List(frontend.Handlers), depth+1)},
			{kind: nodeScope, children: b.pythonNodes(p, n.List(frontend.Orelse), depth+1)},
			{kind: nodeScope, children: b.pythonNodes(p, n.List(frontend.Finalbody), depth+1)},
		}
	case frontend.If:
		out.name = nonNullExit(p, n)
		out.kind = nodeBranch
		out.children = []*bundleNode{
			b.pythonPredicate(p, n.Child(frontend.Test), depth+1),
			{kind: nodeScope, children: b.pythonNodes(p, n.List(frontend.Body), depth+1)},
			{kind: nodeScope, children: b.pythonNodes(p, n.List(frontend.Orelse), depth+1)},
		}
		out.alternatives = true
	case frontend.While, frontend.With, frontend.AsyncWith:
		if n.Kind() == frontend.With || n.Kind() == frontend.AsyncWith {
			out.kind = nodeScope
			out.children = b.pythonNodes(p, n.List(frontend.Items), depth+1)
			out.children = append(out.children, b.pythonNodes(p, n.List(frontend.Body), depth+1)...)

			return out
		}

		out.kind = nodeBranch
		out.loop = n.Kind() == frontend.While

		// Truth tests discard rich comparison values. Visit operands and
		// both alternatives without treating a predicate as an assigned value.
		for _, part := range n.Children() {
			if part == n.Child(frontend.Test) {
				out.children = append(out.children, b.pythonPredicate(p, part, depth+1))
			} else {
				out.children = append(out.children, child(part))
			}
		}
	case frontend.BinOp:
		switch n.String(frontend.Op) {
		case "/":
			out.kind = nodePathJoin
		case "-", "*":
			// Numeric, path and repetition results depend on both operands.
			// Never infer exact text or a callable from an overloaded operator.
			out.kind = nodeAggregate
		case "+":
			out.kind = nodeConcat
		default:
			// Repetition, formatting and user-defined operators may retain
			// operand data, but are not literal string concatenation.
			b.gap = errors.New("python binary operation result is unresolved")
		}

		out.children = []*bundleNode{child(n.Child(frontend.Left)), child(n.Child(frontend.Right))}
	case frontend.UnaryOp:
		if n.String(frontend.Op) == frontend.OpNot {
			out.kind = nodeScalar
		}

		out.children = []*bundleNode{child(n.Child(frontend.Operand))}
	case frontend.ComparisonChain:
		out.kind = nodePythonCompare
		out.children = b.pythonNodes(p, n.List(frontend.Values), depth+1)
	case frontend.Compare:
		out.kind = nodePythonCompare

		switch n.String(frontend.Op) {
		case "is", "is not", "in", "not in":
			out.kind = nodeScalar
		}

		out.children = []*bundleNode{child(n.Child(frontend.Left)), child(n.Child(frontend.Right))}
	default:
		out.children = b.pythonNodes(p, n.Children(), depth+1)
	}

	return out
}

func (b *bundleAnalysis) pythonBinding(target *frontend.Node, value *bundleNode) *bundleNode {
	if target == nil {
		return value
	}

	out := &bundleNode{kind: nodeAssign, children: []*bundleNode{value}}
	if target.Kind() == frontend.Name {
		out.name = target.String(frontend.ID)
	} else if names := simpleUnpackNames(target); len(names) > 0 {
		out.unpack = names
	} else {
		out.globalWrite = true
	}

	return out
}

func (b *bundleAnalysis) pythonPredicate(p *bundleProgram, n *frontend.Node, depth int) *bundleNode {
	if depth > maxBundleProjectionDepth {
		b.gap = errors.New("predicate depth exceeded")
		return nil
	}

	switch n.Kind() {
	case frontend.Compare, frontend.ComparisonChain:
		return &bundleNode{kind: nodeStatement, children: b.pythonNodes(p, n.Children(), depth+1)}
	case frontend.BoolOp, frontend.UnaryOp:
		out := &bundleNode{kind: nodeStatement}
		for _, part := range n.Children() {
			out.children = append(out.children, b.pythonPredicate(p, part, depth+1))
		}

		return out
	default:
		return b.pythonNode(p, n, depth)
	}
}

func (b *bundleAnalysis) pythonAssignment(p *bundleProgram, n *frontend.Node, out *bundleNode, depth int) *bundleNode {
	child := func(n *frontend.Node) *bundleNode { return b.pythonNode(p, n, depth+1) }
	targets := n.List(frontend.Targets)

	target := n.Child(frontend.Target)
	if len(targets) > 0 {
		target = targets[0]
	}

	if n.Kind() == frontend.AnnAssign && n.Child(frontend.FieldValue) == nil {
		// Annotation-only statements evaluate the receiver/index without
		// writing the attribute, item or name being annotated.
		if target := pythonMemberTarget(n); target != nil {
			out.children = []*bundleNode{child(target.Child(frontend.FieldValue))}
			if target.Kind() == frontend.Subscript {
				out.children = append(out.children, child(target.Child(frontend.Slice)))
			}
		}

		return out
	}

	if len(targets) == 1 && (target.Kind() == frontend.Tuple || target.Kind() == frontend.List) {
		if names := simpleUnpackNames(target); len(names) > 0 {
			out.kind, out.unpack = nodeAssign, names
			out.children = []*bundleNode{child(n.Child(frontend.FieldValue))}

			return out
		}
	}

	if len(targets) > 1 || target != nil && (target.Kind() == frontend.Tuple || target.Kind() == frontend.List) {
		// Partial assignment would leave a stale resolver or function binding.
		// Evaluate the RHS, then stop this unsupported write before later sinks.
		out.kind, out.globalWrite = nodeAssign, true
		out.children = []*bundleNode{child(n.Child(frontend.FieldValue))}

		return out
	}

	if target := pythonMemberTarget(n); target != nil {
		out.kind = nodeWrite
		out.valueFirst = n.Kind() != frontend.AugAssign
		out.children = []*bundleNode{child(target.Child(frontend.FieldValue))}

		if target.Kind() == frontend.Attribute {
			out.name, out.known = target.String(frontend.Attr), true
			if regexMutation(out.name) {
				b.regexChanged = true
			}
		} else {
			out.children = append(out.children, child(target.Child(frontend.Slice)))
		}

		out.children = append(out.children, child(n.Child(frontend.FieldValue)))

		return out
	}

	out.kind, out.name = nodeAssign, target.String(frontend.ID)
	if n.Kind() == frontend.AugAssign {
		out.kind, out.text = nodeMutate, n.String(frontend.Op)
	}

	out.children = []*bundleNode{child(n.Child(frontend.FieldValue))}

	return out
}

func pythonMemberTarget(n *frontend.Node) *frontend.Node {
	target := n.Child(frontend.Target)
	if targets := n.List(frontend.Targets); len(targets) > 0 {
		target = targets[0]
	}

	if target != nil && (target.Kind() == frontend.Attribute || target.Kind() == frontend.Subscript) {
		return target
	}

	return nil
}

func pythonParameters(fn *bundleFunction, args *frontend.Node) bool {
	posonly, positional, kwonly := args.List(frontend.Posonlyargs), args.List(frontend.Args), args.List(frontend.KWOnlyargs)
	fn.python = &bundlePythonParameters{positionalOnly: len(posonly), positional: len(posonly) + len(positional)}

	for _, group := range [][]*frontend.Node{posonly, positional, kwonly} {
		for _, arg := range group {
			fn.params = append(fn.params, arg.String(frontend.FieldArg))
			fn.python.required = append(fn.python.required, true)
		}
	}

	for _, field := range []frontend.FieldKind{frontend.Vararg, frontend.Kwarg} {
		if arg := args.Child(field); arg != nil {
			fn.locals[arg.String(frontend.FieldArg)] = true
		}
	}

	dynamic := false
	for i, value := range args.List(frontend.Defaults) {
		dynamic = dynamic || value != nil && value.Kind() != frontend.Constant

		index := fn.python.positional - len(args.List(frontend.Defaults)) + i
		if index >= 0 && index < fn.python.positional {
			fn.python.required[index] = false
		}
	}

	for i, value := range args.List(frontend.KWDefaults) {
		dynamic = dynamic || value != nil && value.Kind() != frontend.Constant
		if index := fn.python.positional + i; value != nil && index < len(fn.params) {
			fn.python.required[index] = false
		}
	}

	return dynamic
}

func (b *bundleAnalysis) pythonCallArguments(p *bundleProgram, n *frontend.Node, out *bundleNode, depth int) {
	for _, arg := range n.List(frontend.Args) {
		if v := b.pythonNode(p, arg, depth+1); v != nil {
			name := ""
			if arg.Kind() == frontend.Starred {
				name = "*"
			}

			out.children = append(out.children, v)
			out.argumentNames = append(out.argumentNames, name)
		}
	}

	for _, kw := range n.List(frontend.Keywords) {
		if v := b.pythonNode(p, kw.Child(frontend.FieldValue), depth+1); v != nil {
			name := kw.String(frontend.FieldArg)
			if name == "" {
				name = "*"
			}

			out.children = append(out.children, v)
			out.argumentNames = append(out.argumentNames, name)
		}
	}
}

func scriptText(p *bundleProgram, n *scriptsyntax.Node) string {
	if n == nil || n.Start < 0 || n.End > len(p.unit.View.Text()) {
		return ""
	}

	value, _ := scriptsyntax.IdentifierText(n.Kind, p.unit.View.Text()[n.Start:n.End])

	return value
}

func bundleScriptLiteral(s string) (string, bool) { return scriptsyntax.Literal(s) }
func (b *bundleAnalysis) scriptNodes(p *bundleProgram, nodes []*scriptsyntax.Node, depth int) []*bundleNode {
	return b.scriptNodesExported(p, nodes, depth, false)
}

func (b *bundleAnalysis) scriptNodesExported(p *bundleProgram, nodes []*scriptsyntax.Node, depth int, exported bool) []*bundleNode {
	var out []*bundleNode

	for _, n := range nodes {
		if v := b.scriptNode(p, n, depth+1, exported); v != nil {
			out = append(out, v)
		}
	}

	return out
}

func (b *bundleAnalysis) scriptNode(p *bundleProgram, n *scriptsyntax.Node, depth int, exported bool) *bundleNode {
	if depth > maxBundleProjectionDepth {
		b.err = errors.New("script bundle projection depth limit")
		return nil
	}

	if n == nil || n.Invalid {
		return nil
	}

	out := b.newNode(p, n.Start, n.End)
	if out == nil {
		return nil
	}

	switch n.Kind {
	case scriptsyntax.KindComment:
		return nil
	case scriptsyntax.KindExportStatement:
		return b.scriptExport(p, n, out, depth)
	case scriptsyntax.KindImportStatement:
		b.scriptImport(p, n)
		return nil
	case scriptsyntax.KindFunctionDeclaration:
		if p.buildingFunction > 0 || len(p.scriptScopes) > 0 {
			out.kind, out.name = nodeAssign, scriptText(p, n.Child(scriptsyntax.FieldName))
			out.children = []*bundleNode{{kind: nodeFunction, function: b.scriptFunction(p, n, depth)}}

			return out
		}

		b.scriptFunctionDeclaration(p, n, depth, exported)

		return nil
	case scriptsyntax.KindArrowFunction, scriptsyntax.KindFunctionExpression:
		out.kind, out.function = nodeFunction, b.scriptFunction(p, n, depth)
	case scriptsyntax.KindClassDeclaration, scriptsyntax.KindClass:
		return b.scriptClass(p, n, out, depth, exported)
	case scriptsyntax.KindMethodDefinition:
		out.kind, out.function = nodeFunction, b.scriptFunction(p, n, depth)
	case scriptsyntax.KindGeneratorFunctionDeclaration, scriptsyntax.KindGeneratorFunction:
		b.gap = errors.New("script generator, class or method bundle values are unresolved")
		return nil
	case scriptsyntax.KindLexicalDeclaration, scriptsyntax.KindVariableDeclaration:
		out.children = b.scriptDeclarations(p, n, depth, exported)
	case scriptsyntax.KindStatementBlock, scriptsyntax.KindCatchClause, scriptsyntax.KindForStatement, scriptsyntax.KindForInStatement, scriptsyntax.KindSwitchBody:
		return b.scriptScope(p, n, out, depth)
	default:
		return b.scriptExpression(p, n, out, depth, exported)
	}

	return out
}

func (b *bundleAnalysis) scriptExpression(p *bundleProgram, n *scriptsyntax.Node, out *bundleNode, depth int, exported bool) *bundleNode {
	child := func(n *scriptsyntax.Node) *bundleNode { return b.scriptNode(p, n, depth+1, false) }
	switch n.Kind {
	case scriptsyntax.KindSequenceExpression:
		out.kind = nodeSequence
		out.children = b.scriptArray(p, n.Children, depth)
	case scriptsyntax.KindAwaitExpression:
		out.kind = nodeAwait
		out.children = []*bundleNode{b.scriptValue(p, n, depth)}
	case scriptsyntax.KindParenthesizedExpression, scriptsyntax.KindAsExpression, scriptsyntax.KindSatisfiesExpression, scriptsyntax.KindTypeAssertion, scriptsyntax.KindNonNullExpression:
		return b.scriptValue(p, n, depth)
	case "this", "import", scriptsyntax.KindIdentifier, scriptsyntax.KindPropertyIdentifier, scriptsyntax.KindShorthandPropertyIdentifier:
		out.kind, out.name = nodeName, scriptText(p, n)
	case scriptsyntax.KindString, scriptsyntax.KindTemplateString:
		return b.scriptLiteral(p, n, out, depth)
	case scriptsyntax.KindArray, scriptsyntax.KindObject:
		return b.scriptCollection(p, n, out, depth)
	case scriptsyntax.KindMemberExpression:
		out.kind, out.name = nodeMember, scriptText(p, n.Child(scriptsyntax.FieldProperty))
		out.children = []*bundleNode{child(n.Child(scriptsyntax.FieldObject))}
	case scriptsyntax.KindSubscriptExpression:
		out.kind = nodeIndex

		out.children = []*bundleNode{child(n.Child(scriptsyntax.FieldObject)), child(n.Child(scriptsyntax.FieldIndex))}
		scriptIndex(p, n, out)
	case scriptsyntax.KindCallExpression, scriptsyntax.KindNewExpression:
		return b.scriptCallNode(p, n, out, depth)
	case scriptsyntax.KindReturnStatement, scriptsyntax.KindExpressionStatement:
		return b.scriptStatement(p, n, out, depth)
	case scriptsyntax.KindVariableDeclarator:
		return b.scriptDeclaration(p, n, out, depth, exported)
	case scriptsyntax.KindSpreadElement:
		out.kind = nodeSpread

		for _, part := range n.Children {
			if part.Kind != "..." && part.Kind != scriptsyntax.KindComment {
				out.children = append(out.children, child(part))
			}
		}
	case scriptsyntax.KindAssignmentExpression:
		return b.scriptAssignment(p, n, out, depth)
	case scriptsyntax.KindAugmentedAssignmentExpression, scriptsyntax.KindUpdateExpression:
		return b.scriptMutation(p, n, out, depth)
	case scriptsyntax.KindUnaryExpression:
		return b.scriptUnary(p, n, out, depth)
	case scriptsyntax.KindBinaryExpression:
		out.kind = scriptBinaryKind(scriptText(p, n.Child(scriptsyntax.FieldOperator)))
		out.children = []*bundleNode{child(n.Child(scriptsyntax.FieldLeft)), child(n.Child(scriptsyntax.FieldRight))}
	case scriptsyntax.KindPair:
		out.kind = nodePair
		key := n.Child(scriptsyntax.FieldKey)
		out.name = b.propertyKey(p, key)
		out.children = []*bundleNode{child(n.Child(scriptsyntax.FieldValue))}
	case scriptsyntax.KindThrowStatement:
		out.kind = nodeThrow
		out.children = []*bundleNode{b.scriptValue(p, n, depth)}
	case scriptsyntax.KindTryStatement:
		out.kind = nodeBranch

		out.children = b.scriptNodes(p, n.Children, depth+1)
		for _, part := range n.Children {
			if part.Kind == scriptsyntax.KindCatchClause {
				out.handlesThrow = true
			}
		}
	case scriptsyntax.KindWhileStatement, scriptsyntax.KindDoStatement:
		out.kind, out.loop = nodeBranch, true
		out.children = b.scriptNodes(p, n.Children, depth+1)
	case scriptsyntax.KindIfStatement:
		return b.scriptIf(p, n, out, depth)
	case scriptsyntax.KindSwitchStatement, scriptsyntax.KindTernaryExpression:
		out.kind = nodeBranch
		out.children = b.scriptNodes(p, n.Children, depth+1)
	default:
		out.children = b.scriptNodes(p, n.Children, depth+1)
	}

	return out
}

func (b *bundleAnalysis) scriptStatement(p *bundleProgram, n *scriptsyntax.Node, out *bundleNode, depth int) *bundleNode {
	if n.Kind == scriptsyntax.KindReturnStatement {
		out.kind = nodeReturn
		out.children = []*bundleNode{b.scriptValue(p, n, depth)}
	} else {
		out.kind = nodeStatement
		out.children = b.scriptNodes(p, n.Children, depth+1)
	}

	return out
}

func (b *bundleAnalysis) scriptLiteral(p *bundleProgram, n *scriptsyntax.Node, out *bundleNode, depth int) *bundleNode {
	out.kind = nodeLiteral

	out.text, out.known = bundleScriptLiteral(scriptText(p, n))
	if !out.known {
		out.kind = nodeAggregate
		out.children = b.scriptNodes(p, n.Children, depth+1)
	}

	return b.literalNode(out)
}

func (b *bundleAnalysis) literalNode(n *bundleNode) *bundleNode {
	if !n.known {
		return n
	}

	const literalScanCostBytes = 64

	// Classify once per source node. The immutable result survives fresh
	// imported-module runtime state in independent Markdown entry points.
	for offset := 0; offset < len(n.text); offset += literalScanCostBytes {
		if !b.step() {
			return nil
		}
	}

	n.credential = literals.HasProviderToken(n.text)

	return n
}

func (b *bundleAnalysis) scriptAssignment(p *bundleProgram, n *scriptsyntax.Node, out *bundleNode, depth int) *bundleNode {
	if left := n.Child(scriptsyntax.FieldLeft); left != nil && (left.Kind == scriptsyntax.KindMemberExpression || left.Kind == scriptsyntax.KindSubscriptExpression) {
		return b.scriptMemberWrite(p, left, n.Child(scriptsyntax.FieldRight), out, depth)
	}

	b.scriptBindingWrite(p, n.Child(scriptsyntax.FieldLeft), n.Child(scriptsyntax.FieldRight), out, depth)

	return out
}

func (b *bundleAnalysis) scriptBindingWrite(p *bundleProgram, target, value *scriptsyntax.Node, out *bundleNode, depth int) {
	out.kind = nodeAssign
	out.children = []*bundleNode{b.scriptNode(p, value, depth+1, false)}

	if target != nil && target.Kind == scriptsyntax.KindIdentifier {
		out.name = scriptText(p, target)
	} else {
		// A partial pattern write could preserve an overwritten resolver alias.
		out.globalWrite = true
	}
}

func (b *bundleAnalysis) scriptDeclaration(p *bundleProgram, n *scriptsyntax.Node, out *bundleNode, depth int, exported bool) *bundleNode {
	target := n.Child(scriptsyntax.FieldName)
	b.scriptBindingWrite(p, target, n.Child(scriptsyntax.FieldValue), out, depth)

	if out.globalWrite {
		// Declaration patterns contain local bindings, never member writes.
		// Clear each unsupported value without stopping independent inspection.
		out.globalWrite, out.locals, out.pattern = false, map[string]bool{}, target
		b.scriptBindingNames(p, target, out.locals, 0)
	}

	if exported {
		b.scriptExportBinding(p, target)
	}

	return out
}

func (b *bundleAnalysis) scriptUnary(p *bundleProgram, n *scriptsyntax.Node, out *bundleNode, depth int) *bundleNode {
	switch scriptText(p, n.Child(scriptsyntax.FieldOperator)) {
	case "delete":
		arg := n.Child(scriptsyntax.FieldArgument)
		if arg != nil && (arg.Kind == scriptsyntax.KindMemberExpression || arg.Kind == scriptsyntax.KindSubscriptExpression) {
			return b.scriptMemberWrite(p, arg, nil, out, depth)
		}

		out.kind, out.globalWrite = nodeAssign, true
	case "void", "typeof":
		out.kind = nodeStatement // Evaluate the operand without carrying its contents forward.
	case "+", "-", "~", "!":
		out.kind = nodeScalar
	}

	out.children = []*bundleNode{b.scriptNode(p, n.Child(scriptsyntax.FieldArgument), depth+1, false)}

	return out
}

// Arithmetic and comparisons produce a number, bigint or boolean even for text operands.
func scriptBinaryKind(op string) string {
	switch op {
	case scriptsyntax.OpAnd, scriptsyntax.OpOr, scriptsyntax.OpNullish:
		return nodeLogical
	case scriptsyntax.OpSubtract, scriptsyntax.OpMultiply, scriptsyntax.OpDivide, scriptsyntax.OpRemainder, scriptsyntax.OpPower, scriptsyntax.OpBitwiseAnd, scriptsyntax.OpBitwiseOr, scriptsyntax.OpBitwiseXor, scriptsyntax.OpLeftShift, scriptsyntax.OpRightShift, scriptsyntax.OpUnsignedRightShift,
		scriptsyntax.OpEqual, scriptsyntax.OpNotEqual, scriptsyntax.OpStrictEqual, scriptsyntax.OpStrictNotEqual, scriptsyntax.OpLess, scriptsyntax.OpLessEqual, scriptsyntax.OpGreater, scriptsyntax.OpGreaterEqual, scriptsyntax.OpIn, scriptsyntax.OpInstanceof, scriptsyntax.OpIncrement, scriptsyntax.OpDecrement:
		return nodeScalar
	}

	return nodeConcat
}

func (b *bundleAnalysis) scriptMemberWrite(p *bundleProgram, left, right *scriptsyntax.Node, out *bundleNode, depth int) *bundleNode {
	out.kind = nodeWrite
	out.children = []*bundleNode{b.scriptNode(p, left.Child(scriptsyntax.FieldObject), depth+1, false)}

	if left.Kind == scriptsyntax.KindMemberExpression {
		out.name, out.known = scriptText(p, left.Child(scriptsyntax.FieldProperty)), true
	} else {
		out.children = append(out.children, b.scriptNode(p, left.Child(scriptsyntax.FieldIndex), depth+1, false))
	}

	out.children = append(out.children, b.scriptNode(p, right, depth+1, false))

	return out
}

func (b *bundleAnalysis) scriptArray(p *bundleProgram, children []*scriptsyntax.Node, depth int) []*bundleNode {
	var out []*bundleNode

	expectItem := true

	for _, c := range children {
		switch c.Kind {
		case scriptsyntax.KindOpenBracket, scriptsyntax.KindCloseBracket, scriptsyntax.KindComment:
			continue
		case scriptsyntax.KindComma:
			if expectItem {
				out = append(out, nil) // An elision occupies an array index.
			}

			expectItem = true
		default:
			out = append(out, b.scriptNode(p, c, depth+1, false))
			expectItem = false
		}
	}

	return out
}

func (b *bundleAnalysis) goStatements(p *bundleProgram, fs *token.FileSet, stmts []ast.Stmt, depth int) []*bundleNode {
	var out []*bundleNode

	for _, s := range stmts {
		if depth > maxBundleProjectionDepth {
			b.gap = errors.New("go bundle projection depth limit")
			break
		}

		if !b.step() {
			break
		}

		n := b.newNode(p, fs.PositionFor(s.Pos(), false).Offset, fs.PositionFor(s.End(), false).Offset)
		if n == nil {
			continue
		}

		switch s := s.(type) {
		case *ast.ExprStmt:
			n = b.goExpr(p, fs, s.X, depth+1)
		case *ast.ReturnStmt:
			n.kind = nodeReturn
			for _, e := range s.Results {
				n.children = append(n.children, b.goExpr(p, fs, e, depth+1))
			}
		case *ast.AssignStmt:
			out = append(out, b.goAssignments(p, fs, s, n, depth)...)
			continue
		case *ast.DeclStmt:
			out = append(out, b.goDeclarations(p, fs, s, n, depth)...)
			continue
		case *ast.BlockStmt:
			n.children = b.goStatements(p, fs, s.List, depth+1)
		case *ast.IfStmt:
			n.kind = nodeBranch
			n.children = append(n.children, b.goExpr(p, fs, s.Cond, depth+1))

			n.children = append(n.children, b.goStatements(p, fs, s.Body.List, depth+1)...)
			if s.Else != nil {
				n.children = append(n.children, b.goStatements(p, fs, []ast.Stmt{s.Else}, depth+1)...)
			}
		case *ast.ForStmt:
			n.kind = nodeBranch
			n.children = b.goStatements(p, fs, s.Body.List, depth+1)
		case *ast.RangeStmt:
			n.kind = nodeBranch
			n.children = b.goStatements(p, fs, s.Body.List, depth+1)
		default:
			continue
		}

		if n != nil {
			out = append(out, n)
		}
	}

	return out
}

func (b *bundleAnalysis) goAssignments(p *bundleProgram, fs *token.FileSet, s *ast.AssignStmt, at *bundleNode, depth int) []*bundleNode {
	var out []*bundleNode

	parallel := len(s.Lhs) > 1 && len(s.Lhs) == len(s.Rhs)

	for i, target := range s.Lhs {
		if id, ok := target.(*ast.Ident); ok {
			n := *at

			n.kind, n.name = nodeAssign, id.Name
			n.rebind = s.Tok != token.DEFINE

			if i < len(s.Rhs) {
				value := b.goExpr(p, fs, s.Rhs[i], depth+1)
				if s.Tok == token.ADD_ASSIGN {
					value = &bundleNode{
						kind: nodeConcat, span: at.span,
						children: []*bundleNode{b.goExpr(p, fs, id, depth+1), value},
					}
				}

				n.children = []*bundleNode{value}
			}

			out = append(out, &n)
		} else if i < len(s.Rhs) {
			parallel = false

			if n := b.goMemberWrite(p, fs, target, s.Rhs[i], at, depth); n != nil {
				out = append(out, n)
			}
		}
	}

	if parallel {
		return assignmentGroup(at, out)
	}

	return out
}

func assignmentGroup(at *bundleNode, assignments []*bundleNode) []*bundleNode {
	n := *at
	n.kind, n.children = nodeAssignGroup, assignments

	return []*bundleNode{&n}
}

func (b *bundleAnalysis) goExpr(p *bundleProgram, fs *token.FileSet, e ast.Expr, depth int) *bundleNode {
	if depth > maxBundleProjectionDepth {
		b.gap = errors.New("go bundle expression depth limit")
		return nil
	}

	if e == nil {
		return nil
	}

	n := b.newNode(p, fs.PositionFor(e.Pos(), false).Offset, fs.PositionFor(e.End(), false).Offset)
	if n == nil {
		return nil
	}

	child := func(e ast.Expr) *bundleNode { return b.goExpr(p, fs, e, depth+1) }
	switch e := e.(type) {
	case *ast.Ident:
		n.kind, n.name = nodeName, e.Name
	case *ast.ArrayType:
		if element, ok := e.Elt.(*ast.Ident); ok && element.Name == "byte" && e.Len == nil {
			n.kind, n.name = nodeName, "[]byte"
		}
	case *ast.BasicLit:
		n.kind = nodeLiteral

		if e.Kind == token.STRING {
			var err error

			n.text, err = strconv.Unquote(e.Value)
			n.known = err == nil
		}

		return b.literalNode(n)
	case *ast.SelectorExpr:
		n.kind, n.name = nodeMember, e.Sel.Name
		n.children = []*bundleNode{child(e.X)}
	case *ast.CallExpr:
		n.kind = nodeCall

		n.children = append(n.children, child(e.Fun))
		for _, a := range e.Args {
			n.children = append(n.children, child(a))
		}
	case *ast.ParenExpr:
		return child(e.X)
	case *ast.BinaryExpr:
		n.kind = nodeScalar
		if e.Op == token.ADD {
			n.kind = nodeConcat
		}

		n.children = []*bundleNode{child(e.X), child(e.Y)}
	case *ast.IndexExpr:
		n.kind = nodeIndex
		n.children = []*bundleNode{child(e.X), child(e.Index)}
	case *ast.KeyValueExpr:
		n.children = []*bundleNode{child(e.Value)}
	case *ast.CompositeLit:
		return b.goComposite(p, fs, e, n, depth)
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			n.kind = nodeAddress
		}

		n.children = []*bundleNode{child(e.X)}
	default:
		return nil
	}

	return n
}

func (b *bundleAnalysis) goComposite(p *bundleProgram, fs *token.FileSet, e *ast.CompositeLit, n *bundleNode, depth int) *bundleNode {
	if goResolverType(p, e.Type) {
		n.kind = nodeResolver
		n.children = append(n.children, b.goExpr(p, fs, e.Type, depth+1))

		for _, field := range e.Elts {
			if kv, ok := field.(*ast.KeyValueExpr); ok {
				if id, ok := kv.Key.(*ast.Ident); !ok || id.Name != "PreferGo" && id.Name != "StrictErrors" {
					b.gap = errors.New("custom Go resolver configuration is unresolved")
				}
			}
		}
	}

	if _, ok := e.Type.(*ast.ArrayType); ok {
		n.kind = nodeArray
	}

	for _, value := range e.Elts {
		if pair, ok := value.(*ast.KeyValueExpr); ok && goMapLiteral(p, e.Type) {
			// Map keys are evaluated data; struct keys are field labels.
			n.children = append(n.children, b.goExpr(p, fs, pair.Key, depth+1))
		}

		n.children = append(n.children, b.goExpr(p, fs, value, depth+1))
	}

	return n
}

func goMapLiteral(p *bundleProgram, typ ast.Expr) bool {
	if _, ok := typ.(*ast.MapType); ok {
		return true
	}

	selector, ok := typ.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Values" {
		return false
	}

	qualifier, ok := selector.X.(*ast.Ident)
	if !ok || p.imports[qualifier.Name].module != "net/url" {
		return false
	}

	tree, ok := p.unit.Tree.(parse.GoTree)

	return ok && tree.Bindings.Lookup(qualifier) == nil
}

func goResolverType(p *bundleProgram, typ ast.Expr) bool {
	selector, ok := typ.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Resolver" {
		return false
	}

	qualifier, ok := selector.X.(*ast.Ident)

	return ok && p.imports[qualifier.Name].module == "net"
}

func (b *bundleAnalysis) goMemberWrite(p *bundleProgram, fs *token.FileSet, target, value ast.Expr, at *bundleNode, depth int) *bundleNode {
	n := *at
	n.kind = nodeWrite

	switch target := target.(type) {
	case *ast.SelectorExpr:
		n.name, n.known = target.Sel.Name, true
		n.children = []*bundleNode{b.goExpr(p, fs, target.X, depth+1)}
	case *ast.IndexExpr:
		n.children = []*bundleNode{b.goExpr(p, fs, target.X, depth+1), b.goExpr(p, fs, target.Index, depth+1)}
	default:
		return nil
	}

	n.children = append(n.children, b.goExpr(p, fs, value, depth+1))

	return &n
}

func (b *bundleAnalysis) buildGo(p *bundleProgram, t parse.GoTree) {
	p.pkg = t.Tree.Name.Name
	for _, imp := range t.Tree.Imports {
		module, e := strconv.Unquote(imp.Path.Value)
		if e != nil {
			continue
		}

		name := path.Base(module)
		if imp.Name != nil {
			name = imp.Name.Name
		}

		p.imports[name] = bundleImport{module: module}
	}

	for _, decl := range t.Tree.Decls {
		if d, ok := decl.(*ast.GenDecl); ok && (d.Tok == token.VAR || d.Tok == token.CONST) {
			n := b.newNode(p, t.Tokens.PositionFor(d.Pos(), false).Offset, t.Tokens.PositionFor(d.End(), false).Offset)
			if n != nil {
				p.body = append(p.body, b.goDeclarations(p, t.Tokens, &ast.DeclStmt{Decl: d}, n, 0)...)
			}
		}

		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil && fn.Recv == nil {
			f := &bundleFunction{program: p, name: fn.Name.Name, exported: ast.IsExported(fn.Name.Name)}
			if fn.Type.Params != nil {
				for _, field := range fn.Type.Params.List {
					for _, name := range field.Names {
						f.params = append(f.params, name.Name)
					}
				}
			}

			f.body = b.goStatements(p, t.Tokens, fn.Body.List, 0)
			p.functions[f.name] = f
		}
	}
}

func (b *bundleAnalysis) pythonImports(n *frontend.Node, out *bundleNode) *bundleNode {
	for _, alias := range n.List(frontend.Names) {
		if !b.step() {
			break
		}

		name, imp := pythonImportBinding(n, alias)
		out.children = append(out.children, &bundleNode{kind: nodeImport, name: name, imported: imp, span: out.span})
	}

	return out
}

func pythonImportBinding(n, alias *frontend.Node) (string, bundleImport) {
	name, as := alias.String(frontend.FieldName), alias.String(frontend.Asname)
	if n.Kind() == frontend.Import {
		module := name
		if as == "" {
			as, _, _ = strings.Cut(name, ".")
			module = as
		}

		return as, bundleImport{module: module, local: true}
	}

	if as == "" {
		as = name
	}

	module := n.String(frontend.FieldModule)
	if level, _ := n.Field(frontend.Level).Integer(); level > 0 {
		module = strings.Repeat(".", int(level)) + module
	}

	return as, bundleImport{module: module, symbol: name, local: true}
}

func (b *bundleAnalysis) scriptImport(p *bundleProgram, n *scriptsyntax.Node) {
	module := b.scriptModuleSpecifier(p, n)

	var walk func(*scriptsyntax.Node)

	walk = func(n *scriptsyntax.Node) {
		if n == nil || !b.step() {
			return
		}

		switch n.Kind {
		case scriptsyntax.KindImportSpecifier:
			name := scriptText(p, n.Child(scriptsyntax.FieldName))

			alias := scriptText(p, n.Child(scriptsyntax.FieldAlias))
			if alias == "" {
				alias = name
			}

			p.imports[alias] = bundleImport{module: module, symbol: name, local: strings.HasPrefix(module, ".")}

			return
		case scriptsyntax.KindNamespaceImport:
			for _, c := range n.Children {
				if c.Kind == scriptsyntax.KindIdentifier {
					p.imports[scriptText(p, c)] = bundleImport{module: module, local: strings.HasPrefix(module, ".")}
				}
			}

			return
		case scriptsyntax.KindImportClause:
			for _, c := range n.Children {
				if c.Kind == scriptsyntax.KindIdentifier {
					symbol := ""
					if strings.HasPrefix(module, ".") {
						symbol = "default"
					}

					p.imports[scriptText(p, c)] = bundleImport{
						module:        module,
						symbol:        symbol,
						defaultImport: true,
						local:         strings.HasPrefix(module, "."),
					}
				}
			}
		}

		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(n)
}

func (b *bundleAnalysis) scriptModuleSpecifier(p *bundleProgram, n *scriptsyntax.Node) string {
	module, ok := bundleScriptLiteral(scriptText(p, n.Child(scriptsyntax.FieldSource)))

	if !ok || module == "" {
		b.gap = errors.New("script module specifier is unresolved")
		// Keep walking the import to retain its unknown local binding names.
		return ""
	}

	return module
}

func (b *bundleAnalysis) scriptFunction(p *bundleProgram, n *scriptsyntax.Node, depth int) *bundleFunction {
	fn := &bundleFunction{async: scriptAsync(n), nested: p.buildingFunction > 0 || len(p.scriptScopes) > 0, program: p, name: scriptText(p, n.Child(scriptsyntax.FieldName)), locals: map[string]bool{}}
	if fn.nested || n.Kind != scriptsyntax.KindFunctionDeclaration {
		fn.self = fn.name
		// This key cannot collide with a source-level identifier. Expressions
		// enter lexical bindings only when their assignment is evaluated.
		fn.name = "*function@" + strconv.Itoa(n.Start) + "*"
	}

	var params []*scriptsyntax.Node
	if list := n.Child(scriptsyntax.FieldParameters); list != nil {
		params = list.Children
	} else if param := n.Child(scriptsyntax.FieldParameter); param != nil {
		params = []*scriptsyntax.Node{param}
	}

	for _, c := range params {
		if c.Kind == scriptsyntax.KindOpenParen || c.Kind == scriptsyntax.KindCloseParen || c.Kind == scriptsyntax.KindComma || c.Kind == scriptsyntax.KindComment {
			continue
		}

		name := c
		if c.Kind == scriptsyntax.KindRequiredParameter || c.Kind == scriptsyntax.KindOptionalParameter {
			name = c.Child(scriptsyntax.FieldPattern)
		}

		if !b.scriptParameter(p, fn, c, name, depth) {
			return nil
		}
	}

	if body := n.Child(scriptsyntax.FieldBody); body != nil {
		p.buildingFunction++
		if body.Kind == scriptsyntax.KindStatementBlock {
			b.scriptFunctionLocals(p, body.Children, fn.locals, true, 0)
			fn.body = b.scriptNodes(p, body.Children, depth+1)
		} else if value := b.scriptNode(p, body, depth+1, false); value != nil {
			fn.body = []*bundleNode{{kind: nodeReturn, span: value.span, children: []*bundleNode{value}}}
		}

		p.buildingFunction--
	}

	if fn.self != "" {
		fn.locals[fn.self] = true
	}

	fn.nested = fn.nested || b.scriptCaptures(p, fn.body, fn.locals, 0)

	b.scriptGlobalWrites(fn.body, fn.locals, 0)

	p.functions[fn.name] = fn

	return fn
}

func (b *bundleAnalysis) goDeclarations(p *bundleProgram, fs *token.FileSet, s *ast.DeclStmt, n *bundleNode, depth int) []*bundleNode {
	var out []*bundleNode

	if d, ok := s.Decl.(*ast.GenDecl); ok {
		for _, spec := range d.Specs {
			if v, ok := spec.(*ast.ValueSpec); ok {
				var assignments []*bundleNode

				for i, id := range v.Names {
					x := *n

					x.kind, x.name = nodeAssign, id.Name
					if i < len(v.Values) {
						x.children = []*bundleNode{b.goExpr(p, fs, v.Values[i], depth+1)}
					} else if goResolverType(p, v.Type) {
						zero := *n
						zero.kind = nodeResolver
						zero.children = []*bundleNode{b.goExpr(p, fs, v.Type, depth+1)}
						x.children = []*bundleNode{&zero}
					}

					assignments = append(assignments, &x)
				}

				if len(v.Names) > 1 && len(v.Names) == len(v.Values) {
					assignments = assignmentGroup(n, assignments)
				}

				out = append(out, assignments...)
			}
		}
	}

	return out
}

func simpleUnpackNames(target *frontend.Node) []string {
	elts := target.List(frontend.Elts)
	if len(elts) > maxBundleBindings {
		return nil
	}

	names := make([]string, 0, len(elts))
	for _, item := range elts {
		if item.Kind() != frontend.Name {
			return nil
		}

		names = append(names, item.String(frontend.ID))
	}

	return names
}

func (b *bundleAnalysis) pythonComprehension(p *bundleProgram, n *frontend.Node, out *bundleNode, depth int, child func(*frontend.Node) *bundleNode) *bundleNode {
	// Iterator targets are local. Named expressions bind in the enclosing frame.
	out.kind, out.locals = nodeScope, map[string]bool{}
	out.comprehension = true

	for _, gen := range n.List(frontend.Generators) {
		target := gen.Child(frontend.Target)
		b.pythonLocalTarget(target, out.locals, depth+1)

		iter := &bundleNode{kind: nodeIteration, children: []*bundleNode{child(gen.Child(frontend.Iter))}}

		out.children = append(out.children, b.pythonBinding(target, iter))
		for _, test := range gen.List(frontend.Ifs) {
			out.children = append(out.children, b.pythonPredicate(p, test, depth+1))
		}
	}

	for _, field := range []frontend.FieldKind{frontend.Key, frontend.FieldValue, frontend.Elt} {
		if item := n.Child(field); item != nil {
			out.children = append(out.children, child(item))
		}
	}

	return out
}

func scriptIndex(p *bundleProgram, n *scriptsyntax.Node, out *bundleNode) {
	if idx := n.Child(scriptsyntax.FieldIndex); idx != nil && idx.Kind == scriptsyntax.KindNumber && out.children[1] != nil {
		out.children[1].kind = nodeNumericIndex
		out.children[1].text = scriptText(p, idx)
	}
}
