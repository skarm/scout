package bundle

import (
	"errors"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/languages/literals"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/report"
)

const (
	maxBundleEvalDepth   = 128
	maxBundleCallDepth   = 96
	maxActiveBundleCalls = 16
	maxBundleRelatedRefs = 6
	maxBundleParameters  = 1024
	maxBundleConcatBytes = 4096
)

type bundleValue struct {
	literalSource        *report.SourceRef
	record               *pyRecord
	py                   *pyOrigin
	promise              *promiseValue
	branch               *bundleNode // Set only on the conditional scope marker.
	fields               map[string]bundleValue
	closure              map[string]bundleValue
	methods              *classMembers
	request              *requestState
	initializer          *bundleFunction
	secret, remote       *report.SourceRef
	function             *bundleFunction
	module               *bundleProgram
	resolver             *bundleResolver
	resolverReceiver     *bundleNode
	origin               string
	literalPrefix        string
	joinSeparator        *string
	name, text           string
	refs                 []report.SourceRef
	listID               *listIdentity
	listVersion          int
	variants             *argvVariants
	argvPrefix           []bundleValue
	items                []bundleValue
	regex                regexFact
	containsRegexBinding bool
	thrown               bool
	pending              bool
	projected            bool
	parameter            bool
	optional             bool
	instance             bool
	known                bool
	remoteKind           uint8 // 1=response object; 2=body bytes/text; 3=body reader method
	unbound              bool
	uncertainFunction    bool
	containsFunctions    bool
	returned             bool // Control flow within a function; cleared at call boundaries.
}

func (v bundleValue) hasCallableIdentity() bool {
	return v.function != nil || v.module != nil || v.resolver != nil || v.containsFunctions || v.uncertainFunction
}

func (v bundleValue) hasSymbolicName() bool {
	return v.name != "" && v.secret == nil && v.remote == nil
}

func (b *bundleAnalysis) inspectProgram(p *bundleProgram) {
	b.initializeProgram(p)

	for _, key := range bundleFunctionNames(p) {
		if b.err != nil {
			return
		}

		prev := b.standalone
		b.standalone = true
		b.callClosure(p.functions[key], nil, nil, 0)
		b.standalone = prev

		if b.globalWriteStop {
			// A hypothetical standalone invocation must not abort independent
			// module inspection. Its unsupported state still leaves a gap.
			if b.gap == nil {
				b.gap = b.err
			}

			b.err, b.globalWriteStop = nil, false
		}
	}
}

func bundleFunctionNames(p *bundleProgram) []string {
	keys := make([]string, 0, len(p.functions))
	for key := range p.functions {
		keys = append(keys, key)
	}

	sort.Strings(keys)

	return keys
}

func (b *bundleAnalysis) initializeProgram(p *bundleProgram) {
	if p.initialized || p.initializing {
		return
	}

	p.initializing = true
	p.globals = map[string]bundleValue{}

	if p.language == language.JavaScript || p.language == language.TypeScript {
		for _, name := range bundleFunctionNames(p) {
			if !strings.HasPrefix(name, "*function@") {
				b.bindValue(p.globals, name, bundleValue{function: p.functions[name]})
			}
		}
	}

	b.evalBlock(p, p.body, p.globals, 0)
	p.initializing = false
	p.initialized = true
	p.failed = b.err != nil
}

func (b *bundleAnalysis) refNode(p *bundleProgram, n *bundleNode) report.SourceRef {
	return b.reference(p.file, n.span.Start, n.span.End)
}

func (b *bundleAnalysis) projectModule(p *bundleProgram, imp bundleImport) *bundleProgram {
	if p.language == language.TypeScript && b.projects != nil && !strings.HasPrefix(imp.module, "node:") {
		loc := b.addresses[p.file]
		for _, candidate := range b.projects.Candidates(loc, imp.module) {
			if !b.step() {
				return nil
			}

			if target := b.projects.Target(loc, candidate); target != "" {
				return b.programs[target]
			}
		}
	}

	return nil
}

func (b *bundleAnalysis) localModule(p *bundleProgram, imp bundleImport) *bundleProgram {
	if !imp.local {
		return b.projectModule(p, imp)
	}

	rel := imp.module

	var candidates []string

	if p.language == language.Python {
		level := 0
		for strings.HasPrefix(rel, ".") {
			level++
			rel = strings.TrimPrefix(rel, ".")
		}

		rel = strings.ReplaceAll(rel, ".", "/")
		if level > 1 {
			rel = strings.Repeat("../", level-1) + rel
		}

		candidates = []string{rel + ".py", path.Join(rel, "__init__.py")}
	} else {
		candidates = []string{rel}
		// NodeNext source imports use the emitted extension. Consider both
		// source and emitted files, keeping ambiguity explicit if both exist.
		if p.language == language.TypeScript {
			switch path.Ext(rel) {
			case ".js":
				candidates = append(candidates, strings.TrimSuffix(rel, ".js")+".ts", strings.TrimSuffix(rel, ".js")+".tsx")
			case ".mjs":
				candidates = append(candidates, strings.TrimSuffix(rel, ".mjs")+".mts")
			case ".cjs":
				candidates = append(candidates, strings.TrimSuffix(rel, ".cjs")+".cts")
			}
		}

		if path.Ext(rel) == "" {
			for _, ext := range []string{".js", ".ts", ".mjs", ".mts", ".tsx", ".jsx"} {
				candidates = append(candidates, rel+ext, path.Join(rel, "index"+ext))
			}
		}
	}

	var found *bundleProgram

	for _, candidate := range candidates {
		if d := b.resolveLocal(p.file, candidate); d != nil {
			if target := b.programs[d.Artifact().Metadata().Path]; target != nil {
				if found != nil && found != target {
					b.gap = errors.New("ambiguous captured local module")
					return nil
				}

				found = target
			}
		}
	}

	return found
}

func (b *bundleAnalysis) name(p *bundleProgram, name string, env map[string]bundleValue) bundleValue {
	if v, ok := env[name]; ok {
		if v.unbound {
			b.gap = errors.New("read before local assignment")
		}

		return v
	}

	if imp, ok := p.imports[name]; ok {
		return b.importValue(p, imp)
	}

	if p.declared[name] {
		// A lexical declaration masks API candidates even before initialization
		// or when its unsupported value could not be projected.
		return bundleValue{}
	}

	if fn := p.functions[name]; fn != nil {
		return bundleValue{function: fn}
	}

	if p.language == language.Go {
		if fn := b.goFunction(p, name); fn != nil {
			return bundleValue{function: fn}
		}
	}

	return bundleValue{name: name}
}

func (b *bundleAnalysis) importValue(p *bundleProgram, imp bundleImport) bundleValue {
	if imp.module == "" {
		b.gap = errors.New("imported module binding is unresolved")
		return bundleValue{}
	}

	if target := b.localModule(p, imp); target != nil {
		if imp.defaultImport {
			return b.exportValue(target, "default")
		}

		if imp.symbol != "" {
			return b.exportValue(target, imp.symbol)
		}

		return bundleValue{module: target}
	}

	if strings.HasPrefix(imp.module, ".") {
		b.gap = errors.New("local module reference is unresolved")
		return bundleValue{}
	}

	v := bundleValue{name: strings.TrimPrefix(imp.module, "node:")}
	if p.language == language.Python && !b.regexChanged {
		v.regex = b.resolveRegexImport(p, imp)
	}

	if imp.symbol != "" {
		v.name += "." + imp.symbol
	}

	return v
}

func (b *bundleAnalysis) exportValue(p *bundleProgram, name string) bundleValue {
	if p.language == language.Python || p.language == language.JavaScript || p.language == language.TypeScript {
		if imp, ok := p.forwarding[name]; ok {
			return b.forwardValue(p, imp)
		}

		binding, ok := name, p.language == language.Python
		if !ok {
			binding, ok = p.exports[name]
		}

		if ok && !p.initializing {
			b.initializeProgram(p)

			if p.failed {
				b.gap = errors.New("captured module initialization is incomplete")
				return bundleValue{}
			}

			if value, exists := p.globals[binding]; exists {
				return value
			}
		}
	} else if fn := p.functions[name]; fn != nil && fn.exported {
		return bundleValue{function: fn}
	}

	b.gap = errors.New("captured local export or cyclic initialization is unresolved")

	return bundleValue{}
}

func mergeBundleValue(a, c bundleValue) bundleValue {
	a.containsRegexBinding = a.exposesRegex() || c.exposesRegex()

	a.regex = regexFact{}
	if a.py == nil && c.py != nil {
		a.py = c.py
	}

	if a.literalSource != c.literalSource {
		a.literalSource = nil
	}

	if a.literalPrefix != c.literalPrefix {
		a.literalPrefix = ""
	}

	if a.joinSeparator != c.joinSeparator {
		a.joinSeparator = nil
	}

	a.known = a.known && c.known && a.text == c.text
	if !a.known {
		a.text = ""
	}

	a.containsFunctions = a.containsFunctions || c.containsFunctions
	a.pending = a.pending || c.pending
	a.optional = a.optional || c.optional

	if a.uncertainFunction || c.uncertainFunction {
		a.uncertainFunction = true
		a.function, a.module, a.name = nil, nil, ""
		a.resolver = nil
		a.resolverReceiver = nil
	}

	if a.secret == nil {
		a.secret = c.secret
	}

	if a.remote == nil {
		a.remote = c.remote
		a.remoteKind = c.remoteKind
	}

	cloned := false

	for _, ref := range c.refs {
		seen := false
		for _, r := range a.refs {
			seen = seen || r == ref
		}

		if !seen && len(a.refs) < maxBundleRelatedRefs {
			if !cloned {
				a.refs = slices.Clone(a.refs)
				cloned = true
			}

			a.refs = append(a.refs, ref)
		}
	}

	return a
}

func (b *bundleAnalysis) evalBlock(p *bundleProgram, nodes []*bundleNode, env map[string]bundleValue, depth int) bundleValue {
	for _, n := range nodes {
		if n == nil {
			continue
		}

		v := b.eval(p, n, env, depth+1)
		if b.err != nil {
			return bundleValue{}
		}

		if v.returned || v.thrown {
			return v
		}

		if n.kind == nodeBranch && n.name != "" && p.language == language.Python {
			if value := env[n.name]; value.regex.kind == regexOptional {
				value.regex.kind = regexDigits
				env[n.name] = value
			}
		}
	}

	return bundleValue{}
}

func (b *bundleAnalysis) eval(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int) bundleValue {
	if n == nil || !b.step() {
		return bundleValue{}
	}

	if depth > maxBundleEvalDepth {
		b.err = errors.New("bundle expression depth limit")
		return bundleValue{}
	}

	child := func(i int) bundleValue {
		if i >= len(n.children) {
			return bundleValue{}
		}

		return b.eval(p, n.children[i], env, depth+1)
	}

	switch n.kind {
	case nodeTemplate:
		v := b.evalAggregate(p, n, env, depth)

		v.origin = n.text
		if p.language == language.Python {
			v.literalPrefix = n.literalPrefix
		}

		return v
	case nodePair:
		return child(0)
	case nodeSpread:
		return b.evalValueNode(p, n, env, depth)
	case nodeIteration:
		seq := child(0)

		if n.keys {
			return bundleValue{}
		}

		if seq.hasCallableIdentity() {
			b.gap = errors.New("iteration over callable values")
		}

		value := bundleValue{secret: seq.secret, remote: seq.remote, remoteKind: seq.remoteKind, refs: seq.refs}
		if p.language == language.Python && len(n.children) == 1 {
			value.regex = regexIteration(n.children[0])
		}

		return value
	case nodeName:
		return b.name(p, n.name, env).currentList()
	case nodeLiteral:
		return b.literalValue(p, n)
	case nodeFields:
		return b.initializeFields(p, n, env, env["this"], depth)
	case nodeCaught:
		if b.handler != nil {
			return b.handler.value
		}

		return bundleValue{}
	case nodeThrow:
		v := child(0)
		if b.handler != nil {
			b.handler.value = mergeBundleValue(b.handler.value, v)
			b.handler.exception = n.name
		}

		return bundleValue{thrown: true}
	case nodeFunction:
		v := bundleValue{function: n.function, methods: n.methods, initializer: n.initializer}
		if n.methods != nil && len(n.children) > 0 {
			return b.initializeFields(p, n, env, v, depth)
		}

		if n.function != nil && n.function.nested {
			v.closure = env
		}

		return v
	default:
		return b.evalOperation(p, n, env, depth, child)
	}
}

func (b *bundleAnalysis) evalOperation(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int, child func(int) bundleValue) bundleValue {
	switch n.kind {
	case nodeImport:
		return b.assignValue(p, n, env, b.importValue(p, n.imported))
	case nodeAssign, nodeDeclare, nodeMutate:
		return b.evalAssignment(p, n, env, depth)
	case nodeAssignGroup:
		return b.evalAssignmentGroup(p, n, env, depth)
	case nodeMember, nodeIndex:
		return b.evalMember(p, n, env, depth)
	case nodeCall, nodeConstruct:
		return b.evalCall(p, n, env, depth+1)
	case nodeResolver, nodeAddress, nodeWrite:
		return b.evalResolverNode(p, n, env, depth)
	case nodeScope:
		return b.evalScope(p, n, env, depth)
	case nodeSequence:
		var v bundleValue
		for _, c := range n.children {
			v = b.eval(p, c, env, depth+1)
		}

		if n.record != nil {
			v.record = n.record
		}

		return v
	case nodeScalar:
		return b.evalScalar(p, n, env, depth)
	case nodePythonCompare:
		return b.evalPythonComparison(p, n, env, depth)
	case nodePathJoin:
		a, c := child(0), child(1)

		v := mergeBundleValue(bundleValue{}, mergeBundleValue(a, c))
		if a.py != nil && a.py.kind == "path" {
			v.py = a.py
		}

		return v
	case nodeConcat, nodeLogical:
		a := child(0)

		var c bundleValue
		if branch := logicalRightBranch(n); branch != nil {
			c = b.evalBranch(p, branch, env, depth)
		} else {
			c = child(1)
		}

		return b.mergeOperands(p, n, a, c)
	case nodeGuard:
		return b.evalGuard(p, n, env, depth)
	case nodeTry:
		return b.pythonTry(p, n, env, depth)
	case nodeBranch:
		if n.loop {
			return b.evalLoop(p, n, env, depth)
		}

		return b.evalBranch(p, n, env, depth)
	case nodeReturn, nodeAwait:
		return b.evalValueNode(p, n, env, depth)
	case nodeStatement:
		b.evalBlock(p, n.children, env, depth+1)
		return bundleValue{}
	default:
		return b.evalAggregate(p, n, env, depth)
	}
}

func (b *bundleAnalysis) mergeOperands(p *bundleProgram, n *bundleNode, a, c bundleValue) bundleValue {
	v := mergeBundleValue(a, c)
	if p.language == language.Python {
		b.concatList(&v, a, c)
	}

	// Logical operators select an operand. The merge already retains
	// exact text when both possible results agree.
	if n.kind == nodeConcat {
		v.known = a.known && c.known && len(a.text)+len(c.text) <= maxBundleConcatBytes
		if v.known {
			v.text = a.text + c.text
		}
	}

	v.name = ""

	if a.hasCallableIdentity() || c.hasCallableIdentity() {
		b.gap = errors.New("compound bundle callable or module value is unresolved")
		v.function, v.module, v.items = nil, nil, nil
		v.uncertainFunction = true
		v.resolver = nil
		v.resolverReceiver = nil
	}

	return v
}

// Only the right operand is conditional. Join its possible writes with the
// state after the left operand. Names and literals cannot change bindings.
func logicalRightBranch(n *bundleNode) *bundleNode {
	if n.kind != nodeLogical || len(n.children) != 2 || n.children[1] == nil {
		return nil
	}

	switch n.children[1].kind {
	case nodeLiteral, nodeName:
		return nil
	default:
		return &bundleNode{kind: nodeLogical, children: n.children[1:]}
	}
}

// Equality of two known built-in strings yields a boolean, not either input
// string. Rich comparison on unknown Python objects may return arbitrary data;
// retain its possible origins while recording that result as unresolved.
func (b *bundleAnalysis) evalPythonComparison(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int) bundleValue {
	var result bundleValue

	stringsOnly := len(n.children) == 2
	for _, operand := range n.children {
		value := b.eval(p, operand, env, depth+1)
		stringsOnly = stringsOnly && value.known && !value.hasCallableIdentity()
		result = mergeBundleValue(result, value)
	}

	if !stringsOnly && (result.remote != nil || result.secret != nil || result.hasCallableIdentity()) {
		b.gap = errors.New("python rich comparison result is unresolved")
		return result
	}

	return bundleValue{secret: result.secret, refs: result.refs}
}

// Evaluate each operand once. A primitive may depend on the original data,
// but it no longer represents the original text, response object or callable.
func (b *bundleAnalysis) evalScalar(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int) bundleValue {
	var result bundleValue

	for _, operand := range n.children {
		v := b.eval(p, operand, env, depth+1)
		if v.hasCallableIdentity() {
			b.gap = errors.New("compound bundle callable or module value is unresolved")
		}

		if v.secret != nil && result.secret == nil {
			result = bundleValue{secret: v.secret, refs: v.refs}
		}
	}

	return result
}

func (b *bundleAnalysis) evalValueNode(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int) bundleValue {
	var v bundleValue
	if len(n.children) == 1 {
		v = b.eval(p, n.children[0], env, depth+1)
	} else {
		for _, child := range n.children {
			v = mergeBundleValue(v, b.eval(p, child, env, depth+1))
		}
	}

	if n.kind == nodeAwait && v.promise != nil {
		if v.promise.failure != nil && b.handler != nil {
			b.handler.value = mergeBundleValue(b.handler.value, *v.promise.failure)
		}

		if v.promise.rejected {
			if b.handler != nil {
				b.handler.value = mergeBundleValue(b.handler.value, v.promise.payload)
			}

			return bundleValue{thrown: true}
		}

		v = v.promise.payload
	}

	v.returned = n.kind == nodeReturn

	return v
}

func (b *bundleAnalysis) evalAggregate(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int) bundleValue {
	var v bundleValue
	if n.kind == nodeArray {
		v.items = make([]bundleValue, 0, len(n.children))
		if p.language == language.Python && n.mutableList {
			v.freshList()
		}
	}

	for _, child := range n.children {
		x := b.eval(p, child, env, depth+1)
		if n.kind == nodeAggregate && (x.returned || x.thrown) {
			return x
		}

		if n.kind == nodeObject && child != nil && (child.kind == nodePair || child.kind == nodeName) && child.name != "" {
			if v.fields == nil {
				v.fields = map[string]bundleValue{}
			}

			v.fields[child.name] = x
			if x.function != nil && !x.uncertainFunction {
				continue
			}
		}

		if (n.kind == nodeObject || n.kind == nodeArray) && x.hasCallableIdentity() {
			v.containsFunctions = true
		}

		v = mergeBundleValue(v, x)
		if n.kind == nodeArray && (v.items != nil || v.variants != nil) {
			b.appendElement(&v, child, x)
		}
	}

	return v
}

func (b *bundleAnalysis) literalValue(p *bundleProgram, n *bundleNode) bundleValue {
	v := bundleValue{text: n.text, known: n.known}
	if n.noneLiteral {
		v.regex.kind = regexNone
	}

	if n.known && p.language == language.Python && b.python != nil {
		ref := b.refNode(p, n)
		v.literalSource = &ref
	}

	if n.credential {
		ref := b.refNode(p, n)
		v.secret = &ref
		b.secret(p.file, ref)
	}

	return v
}

func (b *bundleAnalysis) evalAssignment(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int) bundleValue {
	v := bundleValue{}
	if len(n.children) > 0 {
		v = b.eval(p, n.children[0], env, depth+1)
	}

	if len(n.unpack) > 0 {
		b.unpackPython(p, n, env, v)
		return bundleValue{}
	}

	return b.assignValue(p, n, env, v)
}

func (b *bundleAnalysis) evalAssignmentGroup(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int) bundleValue {
	// Go evaluates all right-hand expressions before updating any binding.
	values := make([]bundleValue, len(n.children))
	for i, assignment := range n.children {
		if !b.step() {
			return bundleValue{}
		}

		values[i] = b.eval(p, assignment.children[0], env, depth+1)
	}

	for i, assignment := range n.children {
		if !b.step() {
			return bundleValue{}
		}

		b.assignValue(p, assignment, env, values[i])
	}

	return bundleValue{}
}

func (v bundleValue) trackedBinding() bool {
	return v.hasCallableIdentity() || v.sensitiveSymbol() || v.secret != nil || v.remote != nil || v.known || v.origin != "" || v.methods != nil || v.optional
}

func (b *bundleAnalysis) assignValue(p *bundleProgram, n *bundleNode, env map[string]bundleValue, v bundleValue) bundleValue {
	if n.globalWrite && b.err == nil && (n.name == "" || v.trackedBinding() || env[n.name].trackedBinding()) {
		// Cross-frame global state is not modeled. Stop this evaluation before
		// another frame can read a stale copied global value.
		b.err = errors.New("script global binding writes are unresolved")
		if p.language == language.Python {
			b.err = errors.New("complex Python binding writes are unresolved")
		}

		b.globalWriteStop = true

		return bundleValue{}
	}

	if n.pattern != nil {
		b.bindScriptPattern(p, n.pattern, v, env, 0)
		return bundleValue{}
	}

	if n.locals != nil {
		b.gap = errors.New("destructured script binding values are unresolved")
		for name := range n.locals {
			b.bindValue(env, name, bundleValue{uncertainFunction: true})
		}

		return bundleValue{}
	}

	previous, exists := env[n.name]
	if n.rebind && previous.resolver != nil && (v.resolver != previous.resolver || v.name != previous.name) {
		// Go frames currently copy global bindings. A rebinding must stop
		// before a caller can continue with an obsolete resolver value.
		b.err = errors.New("resolver rebinding in Go is unresolved")
		b.globalWriteStop = true

		return bundleValue{}
	}

	if n.kind == nodeDeclare && exists {
		return previous
	}

	if n.kind == nodeMutate {
		if p.language == language.Python {
			v = b.compoundPythonValue(n, env, previous, v)
		}

		v = mergeBundleValue(v, previous)
		if previous.hasCallableIdentity() || v.hasCallableIdentity() {
			b.gap = errors.New("compound bundle function write is unresolved")
			v.uncertainFunction = true
		}

		v.function, v.module, v.name, v.known = nil, nil, "", false
		v.resolver = nil
		v.resolverReceiver = nil
	}

	if branch := env["*conditional*"].branch; branch != nil && !previous.unbound {
		// Back edges are joined with the entry state after the iteration.
		// Flattened alternatives cannot establish which overwrite executes.
		if !branch.loop && (previous.secret != nil && v.secret == nil || previous.remote != nil && v.remote == nil) {
			b.gap = errors.New("conditional bundle provenance overwrite is unresolved")
		}

		v = b.conditionalAssignment(previous, v, exists)
	}

	if n.name != "" {
		b.bindValue(env, n.name, v)
	}

	return v
}

func (b *bundleAnalysis) conditionalAssignment(previous, v bundleValue, exists bool) bundleValue {
	v.regex = v.regex.join(previous.regex)
	if v.literalSource != previous.literalSource {
		v.literalSource = nil
	}

	if v.literalPrefix != previous.literalPrefix {
		v.literalPrefix = ""
	}

	if v.joinSeparator != previous.joinSeparator {
		v.joinSeparator = nil
	}

	if exists && (!previous.known || !v.known || previous.text != v.text) {
		v.text, v.known = "", false
	}

	if v.hasCallableIdentity() || previous.hasCallableIdentity() ||
		v.name != previous.name && (v.sensitiveSymbol() || previous.sensitiveSymbol()) {
		b.gap = errors.New("conditional bundle function binding is unresolved")
		v.function, v.module, v.name, v.uncertainFunction = nil, nil, "", true
		v.resolver = nil
		v.resolverReceiver = nil
	}

	if v.name != previous.name {
		v.name = ""
	}

	return v
}

func (v bundleValue) sensitiveSymbol() bool {
	if !v.hasSymbolicName() {
		return false
	}

	root, _, _ := strings.Cut(v.name, ".")
	switch root {
	case "dns", "socket", "process", "os", "child_process", "fs", "net", "http", "https", "requests", "urllib", "fetch", "eval", "exec", "require", "vm":
		return !strings.HasPrefix(v.name, "process.env.")
	}

	return bundleExecution(v.name)
}

func (b *bundleAnalysis) evalScope(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int) bundleValue {
	local := make(map[string]bundleValue, len(env))
	if !copyBundleEntries(b, local, env) {
		return bundleValue{}
	}

	for name := range n.locals {
		if !b.step() {
			return bundleValue{}
		}

		b.bindValue(local, name, bundleValue{})
	}

	if n.catch && p.language != language.Python && b.handler != nil {
		h := b.handler
		b.handler = h.parent
		b.bindScriptPattern(p, n.pattern, h.value, local, 0)
	}

	var v bundleValue
	if n.comprehension {
		v = b.evalAggregate(p, n, local, depth+1)
	} else {
		v = b.evalBlock(p, n.children, local, depth+1)
	}

	if !b.stateReady() {
		return bundleValue{}
	}

	if n.isolated {
		return v
	}

	// Reserve the whole bounded join before publishing any binding.
	if !b.spend(len(local)) {
		return bundleValue{}
	}

	for name, value := range local {
		if !n.locals[name] {
			env[name] = value
		}
	}

	return v
}

func (b *bundleAnalysis) evalBranch(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int) bundleValue {
	local := make(map[string]bundleValue, len(env))
	if !copyBundleEntries(b, local, env) {
		return bundleValue{}
	}
	// This source-inaccessible key marks writes in conditional blocks.
	// Function alternatives cannot be represented by one function pointer.
	local["*conditional*"] = bundleValue{branch: n}

	var lists pythonListBranch

	requests := &requestBranch{parent: b.requests}

	b.requests = requests
	defer func() { b.requests = requests.parent; requests.finish(b) }()

	if n.handlesThrow {
		outer := b.handler

		b.handler = &exceptionHandler{parent: outer}
		defer func() { b.handler = outer }()
	}

	var v bundleValue

	for i, c := range n.children {
		if i == listBranchStart(n) {
			lists = b.captureLists(p, local)
		}

		if n.alternatives && i == 2 {
			requests.alternative(b)
			lists.alternative(b, local, env)
		}

		if n.kind == nodeGuard {
			if i == 0 {
				b.bindValue(local, n.name, bundleValue{known: true, text: n.text})
			} else if current := local[n.name]; current.known && current.text == n.text {
				b.bindValue(local, n.name, env[n.name])
			}
		}

		x := b.eval(p, c, local, depth+1)
		if b.err != nil {
			return bundleValue{}
		}

		if x.thrown {
			continue
		}

		if x.returned {
			b.recordExit(local, x)
			continue
		}

		if n.kind == nodeLogical {
			// The caller merges this single result with the left operand.
			v = x
			continue
		}

		if x.hasCallableIdentity() {
			b.gap = errors.New("conditional bundle function value is unresolved")
			x.function, x.module, x.uncertainFunction = nil, nil, true
			x.resolver = nil
			x.resolverReceiver = nil
		}

		v = mergeBundleValue(v, x)
	}
	// Join the observed state with the entry bindings. Unsupported provenance
	// erasures within flattened alternatives already leave an explicit gap.
	// Reserve the whole bounded join before publishing any binding.
	if !b.spend(len(local)) {
		return bundleValue{}
	}

	b.mergeBranchLists(lists, local, env)

	return v
}

func (b *bundleAnalysis) callClosure(fn *bundleFunction, args []bundleValue, closure map[string]bundleValue, depth int) bundleValue {
	if fn == nil {
		return bundleValue{}
	}

	cacheable := b.handler == nil && fn.cacheable(args, closure)
	if summary, ok := b.summaries[fn]; cacheable && ok {
		return summary
	}

	if len(b.recursion) >= maxActiveBundleCalls || depth > maxBundleCallDepth {
		b.gap = errors.New("bundle call graph depth or recursion limit")
		return bundleValue{}
	}

	if _, active := b.active[fn]; active {
		if result, ok := b.recursiveResult(fn, args); ok {
			if fn.decorated {
				return b.decoratedResult(result, args)
			}

			return result
		}
	} else {
		b.active[fn] = struct{}{}
		defer delete(b.active, fn)
	}

	b.recursion = append(b.recursion, callFrame{fn: fn, args: args})
	defer func() { b.recursion = b.recursion[:len(b.recursion)-1] }()

	env := map[string]bundleValue{}

	b.initializeProgram(fn.program)

	if fn.program.failed {
		b.gap = errors.New("captured module initialization is incomplete")
		return bundleValue{}
	}

	if !b.loadBindings(fn, env, closure) {
		return bundleValue{}
	}

	for name := range fn.locals {
		if !b.step() {
			return bundleValue{}
		}

		b.bindValue(env, name, bundleValue{unbound: fn.python != nil})
	}

	if fn.self != "" {
		b.bindValue(env, fn.self, bundleValue{function: fn})
	}

	b.bindParameters(fn, args, env, depth)

	v := b.evalBlock(fn.program, fn.body, env, depth+1)
	if earlier, ok := env["*conditional-return*"]; ok {
		v = b.joinReturn(earlier, v)
	}

	if fn.decorated {
		v = b.decoratedResult(v, args)
	}

	v.returned = false

	frame := b.recursion[len(b.recursion)-1]
	if frame.cyclic && (v.pending || !v.known && v.items == nil && v.fields == nil && v.secret == nil && v.remote == nil && !frame.hasExit) {
		b.gap = errors.New("recursive call without a resolved exit")
	}

	if b.err == nil && cacheable && plainArguments([]bundleValue{v}) {
		if b.summaries == nil {
			b.summaries = map[*bundleFunction]bundleValue{}
		}

		b.summaries[fn] = v
	}

	return v
}

// A conditional exit and the fall-through path both contribute provenance.
func (b *bundleAnalysis) joinReturn(a, c bundleValue) bundleValue {
	if a.remote != c.remote && a.secret == nil && c.secret == nil {
		return bundleValue{optional: true}
	}

	if a.secret != c.secret || a.remote != c.remote {
		if a.secret == nil || c.secret == nil || *a.secret != *c.secret {
			b.gap = errors.New("conditional return provenance differs")
			return bundleValue{}
		}
	}

	if a.hasCallableIdentity() || c.hasCallableIdentity() || a.sensitiveSymbol() || c.sensitiveSymbol() {
		b.gap = errors.New("conditional callable result is unresolved")
		return mergeBundleValue(bundleValue{uncertainFunction: true}, mergeBundleValue(a, c))
	}

	v := joinBranchValue(a, c)
	if a.name != c.name {
		v.name = ""
	}

	v.items = nil
	if len(a.items) > 0 && len(a.items) == len(c.items) && b.spend(len(a.items)) {
		for i, item := range a.items {
			v.items = append(v.items, b.joinReturn(item, c.items[i]))
		}
	}

	return v
}

func (b *bundleAnalysis) bindValue(env map[string]bundleValue, name string, value bundleValue) {
	if b.err != nil {
		return
	}

	if _, exists := env[name]; !exists && len(env) >= maxBundleBindings {
		// Continuing with a rejected shadow/overwrite could resolve a stale
		// function or import instead. Keep earlier observations and stop work.
		b.err = errors.New("bundle binding limit")
		return
	}

	env[name] = value
}

func (b *bundleAnalysis) evalCall(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int) bundleValue {
	if len(n.children) == 0 {
		return bundleValue{}
	}

	callee, args := b.evalCallArguments(p, n, env, depth)
	if b.err != nil {
		return bundleValue{}
	}

	ref := b.refNode(p, n)
	if callee.methods != nil && n.kind == nodeConstruct {
		receiver := bundleValue{instance: true, methods: callee.methods, fields: map[string]bundleValue{}}
		if callee.initializer != nil {
			fields := b.callClosure(callee.initializer, nil, map[string]bundleValue{"this": receiver}, depth+1)
			receiver.fields = fields.fields
		}

		if ctor := callee.methods.instance["constructor"]; ctor != nil {
			b.callClosure(ctor, args, map[string]bundleValue{"this": receiver}, depth+1)
		}

		return receiver
	}

	if callee.function != nil {
		if n.kind == nodeConstruct {
			b.gap = errors.New("local bundle constructor result is unresolved")
			return bundleValue{}
		}

		args, valid := b.bindCallArguments(callee.function, n, args)
		if !valid {
			return bundleValue{}
		}

		v := b.invokeLocal(p, n, callee, args, ref, depth)
		if b.err != nil {
			return bundleValue{}
		}

		if (v.secret != nil || v.remote != nil) && len(v.refs) < maxBundleRelatedRefs {
			v.refs = append(slices.Clone(v.refs), ref)
		}

		if callee.function.async {
			return promised(v, v.thrown)
		}

		return v
	}

	if p.language == language.JavaScript || p.language == language.TypeScript {
		if v, handled := b.promiseCall(callee, args, depth, ref); handled {
			return v
		}
	}

	result := b.externalCall(p, n, callee, args, ref)
	b.regexResult(p, n, callee, args, &result)

	if p.language == language.Python && b.python != nil {
		b.updateList(n, env, args)
		b.python.call(callee, args, n, ref, &result, b.standalone, b.pythonCaller)
	}

	if n.raised {
		// An external exception can expose constructor arguments through
		// BaseException.args and its string representation.
		for _, arg := range args {
			result = mergeBundleValue(result, arg)
		}
	}

	return result
}

// Python keywords retain their parameter identity across captured helper calls.
// Unknown expansions, duplicate assignments and unknown names cannot be flattened
// into positional arguments without inventing a flow.

func (b *bundleAnalysis) functionArguments(fn *bundleFunction, names []string, args []bundleValue) ([]bundleValue, bool) {
	if fn.python == nil {
		return args, true
	}

	if len(fn.params) > maxBundleParameters {
		b.err = errors.New("bundle function parameter budget exceeded")
		return nil, false
	}

	parameters := make(map[string]int, len(fn.params))
	for i, name := range fn.params {
		if !b.step() {
			return nil, false
		}

		parameters[name] = i
	}

	bound := make([]bundleValue, len(fn.params))
	assigned := make([]bool, len(fn.params))

	for i, value := range args {
		if !b.step() {
			return nil, false
		}

		index, valid := i, false
		if i >= len(names) {
			valid = false
		} else if names[i] != "" {
			index, valid = parameters[names[i]]
			valid = valid && index >= fn.python.positionalOnly
		} else {
			valid = i < fn.python.positional
		}

		if !valid || index >= len(bound) || assigned[index] {
			b.gap = errors.New("captured Python call arguments are unresolved")
			return nil, false
		}

		bound[index], assigned[index] = value, true
	}

	for i, required := range fn.python.required {
		if required && !assigned[i] {
			b.gap = errors.New("required captured Python call argument is missing")
			return nil, false
		}
	}

	return bound, true
}

func (b *bundleAnalysis) requireValue(p *bundleProgram, specifier string) bundleValue {
	imp := bundleImport{
		module: specifier,
		local:  strings.HasPrefix(specifier, "."),
	}
	if target := b.localModule(p, imp); target != nil {
		if !target.initializing {
			b.initializeProgram(target)

			if target.common != nil && !target.failed {
				return *target.common
			}
		}

		return bundleValue{module: target}
	}

	if imp.local {
		b.gap = errors.New("commonjs local module is unresolved")
		return bundleValue{}
	}

	return bundleValue{name: strings.TrimPrefix(imp.module, "node:")}
}

func (b *bundleAnalysis) evalCallArguments(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int) (bundleValue, []bundleValue) {
	callee := b.eval(p, n.children[0], env, depth+1)
	if b.err != nil {
		return bundleValue{}, nil
	}

	args := make([]bundleValue, 0, len(n.children)-1)
	for _, c := range n.children[1:] {
		value := b.eval(p, c, env, depth+1)
		if b.err != nil {
			return bundleValue{}, nil
		}

		if c != nil && c.kind == nodeSpread {
			if value.items != nil && b.spend(len(value.items)) {
				args = append(args, value.items...)
				continue
			}

			if callee.function != nil || bundleExecution(callee.name) || value.hasCallableIdentity() {
				b.gap = errors.New("spread arguments have unknown positions")
			}
		}

		args = append(args, value)
	}

	return callee, args
}

func (b *bundleAnalysis) crossFlow(sink, origin report.SourceRef, via []report.SourceRef, signals ...string) {
	cross := sink.Path != origin.Path
	for _, r := range via {
		cross = cross || r.Path != sink.Path
	}

	if !cross {
		return
	}

	refs := make([]report.SourceRef, 0, 1+len(via))
	refs = append(refs, origin)
	refs = append(refs, via...)
	b.emitObservation(ruleCrossFile, sink, "", signals, refs...)
}

func bundleEnvironment(name string) bool {
	switch name {
	case "os.getenv", "os.environ.get", "os.Getenv", "os.LookupEnv":
		return true
	}

	return false
}

func bundleFileRead(name string) bool {
	switch name {
	case "open", "pathlib.Path", "Path", "os.ReadFile", "io/ioutil.ReadFile", "fs.readFileSync", "fs.readFile", "fs.promises.readFile", "fs/promises.readFile":
		return true
	}

	return false
}

func bundleNetwork(name string) (int, bool) {
	switch name {
	case "fetch", "globalThis.fetch", "axios", "axios.get", "axios.post", "axios.put", "axios.patch", "axios.delete", "http.get", "http.request", "https.get", "https.request", "requests.get", "requests.post", "requests.put", "requests.patch", "requests.delete", "httpx.get", "httpx.post", "urllib.request.urlopen", "net/http.Get", "net/http.Post", "net/http.PostForm":
		return 0, true
	case "requests.request", "httpx.request", "net/http.NewRequest", "net/http.NewRequestWithContext":
		if name == "net/http.NewRequestWithContext" {
			return 2, true
		}

		return 1, true
	}

	return 0, false
}

func bundleExecution(name string) bool {
	switch name {
	case "eval", "exec", "os.system", "subprocess.run", "subprocess.call", "subprocess.Popen", "child_process.exec", "child_process.execSync", "child_process.spawn", "child_process.execFile", "vm.runInNewContext", "vm.runInThisContext", "os/exec.Command":
		return true
	}

	return false
}

func bundlePureWrapper(name string) bool {
	switch name {
	case "str", "bytes", "bytearray", "string", "[]byte", "strings.NewReader", "strings.NewReplacer", "strings.TrimSpace", "io.ReadAll", "io/ioutil.ReadAll", "JSON.stringify", "json.dumps", "json.loads", "Buffer.from", "base64.b64decode", "base64.b64encode", "base64.b32encode", "encoding/hex.EncodeToString", "encoding/base32.StdEncoding.EncodeToString", "encoding/base64.StdEncoding.EncodeToString", "encoding/base64.RawURLEncoding.EncodeToString", "atob", "btoa", "encodeURIComponent":
		return true
	}

	return false
}

func (b *bundleAnalysis) evalMember(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int) bundleValue {
	child := func(i int) bundleValue {
		if i >= len(n.children) {
			return bundleValue{}
		}

		return b.eval(p, n.children[i], env, depth+1)
	}
	v := child(0)

	property := n.name
	if n.kind == nodeIndex {
		if v.items != nil && len(n.children) > 1 && n.children[1] != nil && n.children[1].kind == nodeNumericIndex {
			i, e := strconv.Atoi(n.children[1].text)
			if e == nil && i >= 0 && i < len(v.items) {
				return v.items[i]
			}
		}

		key := child(1)
		if !key.known {
			if v.hasCallableIdentity() {
				b.gap = errors.New("dynamic bundle module or function member is unresolved")
			}

			return bundleValue{}
		}

		property = key.text
	}

	if p.language == language.Python && n.kind == nodeMember && property == "join" && v.known && !v.optional {
		separator := v.text
		return bundleValue{joinSeparator: &separator, secret: v.secret, remote: v.remote, remoteKind: v.remoteKind, refs: v.refs}
	}

	v.joinSeparator = nil
	v.literalPrefix = ""

	value := b.memberValue(p, n, v, property)
	if p.language == language.Python && n.kind == nodeMember {
		value.regex = v.regex.member(property)
	}

	if value.py == nil && v.py != nil && p.language == language.Python {
		value.py = v.py.member(property)
	}

	return value
}

func (b *bundleAnalysis) goFunction(p *bundleProgram, name string) *bundleFunction {
	if p.embedded {
		return nil
	}

	var found *bundleFunction

	for _, other := range b.programs {
		if other.file == p.file || other.language != language.Go || other.pkg != p.pkg || !b.sameScope(p.file, other.file) || path.Dir(b.addresses[p.file].Name) != path.Dir(b.addresses[other.file].Name) {
			continue
		}

		if fn := other.functions[name]; fn != nil {
			if found != nil {
				return nil
			}

			found = fn
		}
	}

	if found != nil {
		return found
	}

	return nil
}

func (b *bundleAnalysis) callOutput(callee bundleValue, args []bundleValue, ref report.SourceRef) bundleValue {
	name := callee.name
	if bundleExecution(name) {
		for _, v := range executionInputs(name, args) {
			if v.optional {
				b.gap = errors.New("conditional execution input is unresolved")
			}

			if v.remote != nil && v.remoteKind == 2 {
				b.crossFlow(ref, *v.remote, v.refs)
			}
		}
	}

	if bundlePureWrapper(name) {
		if name == "Buffer.from" && len(args) > 1 {
			// Encoding/offset/length select how input bytes are interpreted;
			// they are not copied into the returned buffer as secret data.
			args = args[:1]
		}

		v := bundleValue{}
		for _, a := range args {
			v = mergeBundleValue(v, a)
		}

		return v
	}

	if callee.secret != nil || callee.remote != nil && callee.remoteKind == 2 {
		if strings.HasSuffix(name, ".hex") || strings.HasSuffix(name, ".toString") {
			callee.text, callee.known = "", false

			return callee
		}
	}

	for _, method := range []string{".read", ".read_text", ".read_bytes", ".text", ".json", ".encode", ".decode"} {
		if strings.HasSuffix(name, method) && (callee.remote != nil || callee.secret != nil) {
			callee.remoteKind = 2
			callee.text, callee.known = "", false

			return callee
		}
	}

	return bundleValue{}
}

// A remote data argument to echo is not downloaded code. Process APIs need an
// untrusted executable operand or a selected interpreter's code-input flag.
func executionInputs(name string, args []bundleValue) []bundleValue {
	if len(args) == 0 {
		return nil
	}

	process := name == "os/exec.Command" || strings.HasPrefix(name, "subprocess.") || name == "child_process.spawn" || name == "child_process.execFile"
	if !process {
		return args[:1]
	}

	if args[0].remote != nil && len(args[0].items) == 0 {
		return args[:1]
	}

	argv := args
	if len(args[0].items) > 0 {
		argv = args[0].items
	} else if len(args) > 1 && len(args[1].items) > 0 {
		argv = append([]bundleValue{args[0]}, args[1].items...)
	}

	if len(argv) < 3 || !argv[0].known || !argv[1].known {
		return nil
	}

	program, flag := path.Base(argv[0].text), argv[1].text
	if literals.IsShell(program) && strings.HasPrefix(flag, "-") && strings.Contains(flag, "c") && !strings.ContainsAny(flag, "nD") {
		return argv[2:3]
	}

	if (program == "python" || program == "python3") && flag == "-c" || (program == "node" || program == "nodejs") && (flag == "-e" || flag == "--eval") {
		return argv[2:3]
	}

	return nil
}

func isSplitCall(n *bundleNode) bool {
	if n.kind != nodeCall || len(n.children) == 0 || n.children[0] == nil {
		return false
	}

	method := n.children[0]

	return method.kind == nodeMember && (method.name == "split" || method.name == "rsplit")
}

// Evaluate the source once. Only a literal sequence supplies exact positions.
// For an unknown iterable keep possible data origins and invalidate old names.
func (b *bundleAnalysis) unpackPython(p *bundleProgram, n *bundleNode, env map[string]bundleValue, v bundleValue) {
	exact := n.children[0] != nil && (n.children[0].kind == nodeArray || n.children[0].kind == nodeCall) && len(v.items) == len(n.unpack)

	dataOnly := n.children[0] != nil && !v.hasCallableIdentity() && (n.children[0].kind == nodeIteration || isSplitCall(n.children[0]))
	if !exact && !dataOnly {
		b.gap = errors.New("python unpacking values are unresolved")
	}

	for i, name := range n.unpack {
		if !b.step() {
			return
		}

		item := bundleValue{projected: dataOnly && isSplitCall(n.children[0]), uncertainFunction: !dataOnly, remote: v.remote, remoteKind: v.remoteKind, secret: v.secret, refs: v.refs}
		if exact {
			item = v.items[i]
		}

		if old := env[name].resolver; old != nil && old != item.resolver {
			b.gap = errors.New("python unpacking replaced a resolver binding")
		}

		b.assignValue(p, &bundleNode{kind: nodeAssign, name: name}, env, item)
	}
}

func (b *bundleAnalysis) bindParameters(fn *bundleFunction, args []bundleValue, env map[string]bundleValue, depth int) {
	for i, name := range fn.params {
		if !b.step() {
			return
		}

		arg := bundleValue{parameter: args == nil}
		if fn.rest && i == len(fn.params)-1 {
			arg.items = args[min(i, len(args)):]
			for _, item := range arg.items {
				arg = mergeBundleValue(arg, item)
			}
		} else if i < len(args) {
			arg = args[i]
		} else if def := fn.defaults[i]; def != nil {
			arg = b.eval(fn.program, def, env, depth+1)
		}

		if pattern := fn.patterns[i]; pattern != nil {
			if args != nil && i >= len(args) && fn.defaults[i] == nil {
				b.gap = errors.New("missing destructured argument")
			}

			b.bindScriptPattern(fn.program, pattern, arg, env, 0)
		} else {
			b.bindValue(env, name, arg)
		}
	}
}

func (b *bundleAnalysis) externalCall(p *bundleProgram, n *bundleNode, callee bundleValue, args []bundleValue, ref report.SourceRef) bundleValue {
	if callee.joinSeparator != nil {
		return b.pythonJoin(callee, n.argumentNames, args)
	}

	if callee.record != nil {
		return callee.record.instance(args, n.argumentNames)
	}

	name := callee.name
	if callee.projected {
		b.gap = errors.New("unresolved callable from destructuring")
	}

	if callee.request != nil && (name == "add_header" || name == "add_unredirected_header") {
		if len(args) != 2 {
			b.gap = errors.New("unresolved header arguments")
		} else {
			callee.request.addHeader(b, name == "add_unredirected_header", args[0], args[1])
		}

		return bundleValue{}
	}

	if name == "urllib.request.Request" {
		return b.pythonRequest(n.argumentNames, args)
	}

	b.observeCallCapabilities(p, n, callee, args, ref)

	if value, ok := b.resolverConstructor(p, n, name, args); ok {
		return value
	}

	if (name == "require" || name == "import") && len(args) == 1 && args[0].known {
		return b.requireValue(p, args[0].text)
	}

	if bundleEnvironment(name) && len(args) > 0 && args[0].known && literals.SensitiveName(args[0].text) {
		b.secret(p.file, ref)
		return bundleValue{secret: &ref}
	}

	if bundleFileRead(name) && len(args) > 0 && args[0].known && literals.SensitivePath(args[0].text) {
		b.secret(p.file, ref)
		return bundleValue{secret: &ref}
	}

	if b.dnsCall(p, n, callee, args, ref) {
		// Resolver results are not HTTP response bodies or executable downloads.
		return bundleValue{}
	}

	if index, ok := bundleNetwork(name); ok {
		for i, arg := range args {
			if arg.request != nil {
				args[i] = arg.request.sent()
			}
		}

		b.networkArgument(p, args, index, ref)
		b.compareCall(ruleIntentNetwork, p, n, name, args, ref)

		for _, v := range args {
			if v.secret != nil {
				b.crossFlow(ref, *v.secret, v.refs, check.SensitiveDataFlow)
			}
		}

		return bundleValue{remote: &ref, remoteKind: 1}
	}

	return b.callOutput(callee, args, ref)
}

func (b *bundleAnalysis) networkArgument(p *bundleProgram, args []bundleValue, index int, ref report.SourceRef) {
	value := ""
	parameter := false

	if index < len(args) {
		arg := args[index]

		value, parameter = arg.origin, arg.parameter
		if arg.known {
			value = arg.text
		}
	}

	if b.pendingEndpoints == nil {
		b.pendingEndpoints = map[endpointContext]bool{}
	}

	if parameter && value == "" && b.scope(p.file) != nil {
		b.recordEndpoint(ref, false)
	} else {
		if canonicalHost(value) != "" {
			b.recordEndpoint(ref, true)
		}

		b.endpoint(p.file, value, ref)
	}
}

func (b *bundleAnalysis) memberValue(p *bundleProgram, n *bundleNode, v bundleValue, property string) bundleValue {
	if v.promise != nil && promiseMethod(property) {
		return bundleValue{name: property, promise: v.promise}
	}

	if v.request != nil {
		switch property {
		case "add_header", "add_unredirected_header":
			return bundleValue{name: property, request: v.request}
		case "data":
			return v.request.data
		case "headers":
			return v.request.headers
		case "unredirected_hdrs":
			return v.request.unredirected
		case "full_url":
			return v.request.url
		}
	}

	if field, ok := v.fields[property]; ok {
		return field
	}

	if v.methods != nil {
		return b.classMember(v, property)
	}

	if v.uncertainFunction {
		b.gap = errors.New("uncertain bundle callable or module member is unresolved")
		return bundleValue{uncertainFunction: true}
	}

	if v.module != nil {
		return b.exportValue(v.module, property)
	}

	if v.function != nil {
		b.gap = errors.New("bundle function member is unresolved")
		return bundleValue{}
	}

	if v.containsFunctions {
		b.gap = errors.New("collection bundle function member is unresolved")
		return bundleValue{}
	}

	if value, ok := b.resolverMember(p, v, property, n); ok {
		return value
	}

	if v.name == "" && v.remote == nil {
		if v.secret == nil {
			// An unknown receiver's property is not a rooted global API name.
			return bundleValue{}
		}

		v.name = "$source"
	}

	if v.remote != nil {
		switch property {
		case "text", "json":
			if p.language == language.Python && property == "text" {
				v.remoteKind = 2
			} else {
				v.remoteKind = 3
			}
		case "content", "body", "Body":
			v.remoteKind = 2
		case "read", "read_text", "read_bytes", "encode", "decode":
			v.remoteKind = 3
		default:
			v.remote = nil
			v.remoteKind = 0
		}

		if v.name == "" {
			v.name = "$response"
		}
	}

	v.name = strings.TrimPrefix(v.name+"."+property, ".")
	if (v.name == "process.env."+property || v.name == "os.environ."+property) && literals.SensitiveName(property) {
		ref := b.refNode(p, n)
		v.secret = &ref
		b.secret(p.file, ref)
	}

	return v
}

// Request builds a value. Only a later network call sends its payload.
func (b *bundleAnalysis) pythonRequest(names []string, args []bundleValue) bundleValue {
	r := &requestState{}

	for i, arg := range args {
		name := ""
		if i < len(names) {
			name = names[i]
		}

		switch {
		case name == "url" || name == "" && i == 0:
			r.url = arg
		case name == "data" || name == "" && i == 1:
			r.data = arg
		case name == "headers" || name == "" && i == 2:
			r.headers = b.requestHeaders(arg)
		case name == "*":
			b.gap = errors.New("unresolved request arguments")
		}
	}

	return bundleValue{request: r}
}

func (b *bundleAnalysis) appendElement(v *bundleValue, child *bundleNode, x bundleValue) {
	if v.listID != nil && (v.variants != nil || x.variants != nil) {
		extra := x
		if child == nil || !child.spread {
			extra = bundleValue{items: []bundleValue{x}}
		}

		v.variants = b.extendVariants(*v, extra)
	}

	if v.items == nil {
		return
	}

	if child == nil || !child.spread {
		v.items = append(v.items, x)
	} else if x.items != nil && b.spend(len(x.items)) {
		v.items = append(v.items, x.items...)
	} else if b.spend(len(x.argvPrefix)) {
		v.items = append(v.items, x.argvPrefix...)
		v.argvPrefix, v.items = v.items, nil
	}
}

func (b *bundleAnalysis) concatList(v *bundleValue, a, c bundleValue) {
	if a.listID != nil {
		v.freshList()
		v.variants = b.extendVariants(a, c)
	}

	if a.items == nil {
		return
	}

	if !b.spend(len(a.items) + len(c.items) + len(c.argvPrefix)) {
		return
	}

	if c.items != nil {
		v.items = append(slices.Clone(a.items), c.items...)
	} else {
		v.argvPrefix, v.items = slices.Concat(a.items, c.argvPrefix), nil
	}
}

func (b *bundleAnalysis) invokeLocal(p *bundleProgram, n *bundleNode, callee bundleValue, args []bundleValue, ref report.SourceRef, depth int) bundleValue {
	prevCaller := b.pythonCaller
	if p.language == language.Python && b.python != nil {
		b.pythonCaller = &ref
	}

	b.callers = append(b.callers, n)
	v := b.callClosure(callee.function, args, callee.closure, depth+1)

	b.callers = b.callers[:len(b.callers)-1]

	b.pythonCaller = prevCaller

	return v
}

// A decorator may replace both the function and its return value. Retain
// possible data origins from the body and arguments, but never project a
// literal, match, or container from the undecorated result.
func (b *bundleAnalysis) decoratedResult(v bundleValue, args []bundleValue) bundleValue {
	v.invalidateList()

	for _, arg := range args {
		arg.invalidateList()
		v = mergeBundleValue(v, arg)
	}

	if v.exposesRegex() {
		b.regexChanged = true
	}

	return bundleValue{containsRegexBinding: v.exposesRegex(), secret: v.secret, remote: v.remote, remoteKind: v.remoteKind, refs: v.refs, py: v.py, pending: v.pending, uncertainFunction: v.hasCallableIdentity()}
}
