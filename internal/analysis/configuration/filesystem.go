package configuration

import (
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/report"
)

type handlerLink struct {
	s     *script
	fn    *jsNode
	index int
}
type fsGraph struct {
	addresses map[string]document.Address
	modules   map[document.Address]*script
}

func (r *Registrations) filesystem(ctx context.Context, docs []document.File, ex report.ExtractionReport, remaining int) {
	if len(r.scripts) == 0 {
		return
	}

	graph := fsGraph{document.CapturedAddresses(docs, ex), map[document.Address]*script{}}
	for _, s := range r.scripts {
		if addr, ok := graph.addresses[s.d.Artifact().Metadata().Path]; ok {
			graph.modules[addr] = s
		}
	}

	for _, d := range docs {
		addr, ok := graph.addresses[d.Artifact().Metadata().Path]
		if !ok || graph.modules[addr] != nil {
			continue
		}

		for _, u := range d.Units() {
			tree, ok := u.Tree.(scriptsyntax.Tree)
			if !ok || tree.Root == nil || u.Origin != "file" {
				continue
			}

			s := &script{ctx: ctx, u: u, d: d, r: r, root: tree.Root, left: remaining, seen: map[*jsNode]map[string]report.SourceRef{}, scopes: map[*jsNode]*scope{}, imports: map[*jsNode]string{}, inParams: map[*jsNode]bool{}}
			s.index(tree.Root, nil)
			remaining = s.left
			graph.modules[addr] = s
		}
	}

	for _, d := range docs {
		if s := graph.modules[graph.addresses[d.Artifact().Metadata().Path]]; s != nil {
			s.environment(s.root, false)
		}
	}

	graph.endpoints(r)

	for _, d := range docs {
		if s := graph.modules[graph.addresses[d.Artifact().Metadata().Path]]; s != nil && s.left <= 0 {
			s.gap(s.root, "source_limit")
		}
	}

	for _, h := range r.handlers {
		x := fsTrace{memo: map[visit]callSummary{}, graph: &graph, tool: &r.tools[h.index], visited: map[visit]bool{}, left: remaining}
		x.solve(h)

		remaining = x.left
		x.finish(h)
		x.groupCauses()
	}
}

type callSummary struct {
	result string
	causes []report.TraceCause
}
type visit struct {
	fn   *jsNode
	args string
}
type fsTrace struct {
	cwdReads    int
	cwd         string
	closed      map[string][]report.SourceRef
	directories []report.SourceRef
	traceCost   int
	returns     map[visit]string
	recursive   map[visit]bool
	changed     bool
	opened      map[string]report.SourceRef
	memo        map[visit]callSummary
	graph       *fsGraph
	tool        *report.Registration
	visited     map[visit]bool
	left        int
	site        *jsNode
	frame       *frame
	limited     bool
}

func (x *fsTrace) issue(s *script, n *jsNode, reason string) {
	ref := s.ref(n)
	s.r.recordGap(report.AnalysisGap{Area: "capabilities", Check: "filesystem", Reason: reason, Path: ref.Path, Start: ref.ByteStart, End: ref.ByteEnd, Review: true})
}

func (g *fsGraph) target(s *script, module, name string) (*script, *jsNode) {
	a, ok := g.addresses[s.d.Artifact().Metadata().Path]
	if !ok || !strings.HasPrefix(module, ".") || strings.Contains(module, "\\") {
		return nil, nil
	}

	a.Name = path.Join(path.Dir(a.Name), module)
	if strings.HasPrefix(a.Name, "../") {
		return nil, nil
	}

	target := g.modules[a]
	if path.Ext(a.Name) == "" {
		for _, ext := range []string{".ts", ".js", ".tsx", ".mjs", "/index.ts", "/index.js"} {
			if t := g.modules[document.Address{Namespace: a.Namespace, Name: a.Name + ext}]; t != nil {
				if target != nil {
					return nil, nil
				}

				target = t
			}
		}
	}

	if strings.HasSuffix(a.Name, ".js") {
		a.Name = strings.TrimSuffix(a.Name, ".js") + ".ts"
		if t := g.modules[a]; t != nil {
			if target != nil {
				return nil, nil
			}

			target = t
		}
	}

	if target == nil || target.scopes[target.root] == nil {
		return nil, nil
	}

	decl := target.scopes[target.root].values[name]
	for _, c := range target.root.Children {
		if c.Kind == "export_statement" && decl != nil && decl.Start >= c.Start && decl.End <= c.End {
			return target, decl
		}
	}

	return nil, nil
}

type callback struct {
	frame   *frame
	targets []*jsNode
	unknown bool
}
type frame struct {
	joining    bool
	negated    []bool
	conditions []report.SourceRef
	guards     []pathGuard
	instances  map[*jsNode]*instance
	instance   *instance
	x          *fsTrace
	s          *script
	vars       map[string]string
	via        []report.SourceRef
	result     string
	callbacks  map[string]callback
}

func (x *fsTrace) call(s *script, fn *jsNode, args []string, via []report.SourceRef, parent, caller *frame, actual []*jsNode) (result string) {
	if fn == nil || fn.Child("body") == nil {
		return ""
	}

	if x.left <= 0 {
		x.cause(s, fn, via, "analysis_budget")
		return ""
	}

	if len(via) > 24 {
		x.cause(s, fn, via, "call_depth")
		return ""
	}

	key := visit{fn, strings.Join(args, "\x00")}

	if caller != nil {
		key.args += caller.callbackKey(actual)
	}

	if v, ok := x.memo[key]; ok {
		for _, c := range v.causes {
			x.recordCause(c.Location, slices.Concat(via, c.Via), c.Reason)
		}

		return v.result
	}

	if x.visited[key] {
		x.recursive[key] = true
		if parent != nil && parent.instance != nil {
			x.cause(s, fn, via, "recursive_instance")
		}

		return x.returns[key]
	}

	beforeCauses := len(x.tool.Causes)
	beforeCwd := x.cwdReads
	beforeFiles := len(x.tool.FileAccess)
	beforeEffects := len(x.tool.Effects)

	x.visited[key] = true
	defer delete(x.visited, key)
	defer func() {
		if x.recursive[key] {
			merged := unionOrigins(x.returns[key], result)
			if merged != x.returns[key] {
				x.changed = true
				x.returns[key] = merged
			}

			result = merged
		}

		if fn.Kind == "function_declaration" && !s.nested(fn) && len(x.tool.Effects) == beforeEffects && len(x.tool.FileAccess) == beforeFiles && !x.handle(result) && x.cwdReads == beforeCwd {
			x.cache(key, result, via, beforeCauses)
		}
	}()

	f := frame{instances: map[*jsNode]*instance{}, x: x, s: s, vars: map[string]string{}, via: via, callbacks: map[string]callback{}}
	if parent != nil {
		f.conditions = slices.Clone(parent.conditions)
		f.negated = slices.Clone(parent.negated)
	}

	if parent != nil && (fn.Kind == "method_definition" || fn.Kind == "arrow_function") {
		f.instance = parent.instance
	}

	if parent != nil && parent.s == s && (fn.Kind == "arrow_function" || fn.Kind == "function_expression" || fn.Kind == "function_declaration" && s.nested(fn)) {
		f.vars = maps.Clone(parent.vars)
		defer f.propagate(parent, fn)

		f.instances = maps.Clone(parent.instances)
	}

	f.parameters(fn, args, caller, actual)
	body := fn.Child("body")

	v := f.eval(body)
	if body.Kind != "statement_block" {
		return v
	}

	return f.result
}

func (f *frame) bind(n *jsNode, value string) {
	if n == nil {
		return
	}

	if n.Kind == "object_pattern" && value == "*" {
		for _, p := range jsArgs(n) {
			switch p.Kind {
			case "pair_pattern":
				f.vars[f.s.text(p.Child("value"))] = identifierHash(f.s.key(p.Child("key")))
			case "shorthand_property_identifier_pattern":
				f.vars[f.s.text(p)] = identifierHash(f.s.text(p))
			}
		}

		return
	}

	if n.Kind == "object_pattern" && value != "" {
		for _, p := range jsArgs(n) {
			if p.Kind == "shorthand_property_identifier_pattern" {
				f.vars[f.s.text(p)] = value
			}
		}

		return
	}

	if n.Kind == "identifier" {
		f.vars[f.s.text(n)] = value
	}
}

func (f *frame) eval(n *jsNode) string {
	if n == nil || f.x.left <= 0 || f.s.ctx.Err() != nil {
		return ""
	}

	old, site := f.x.frame, f.x.site

	f.x.frame, f.x.site = f, n
	defer func() { f.x.frame, f.x.site = old, site }()

	f.x.left--
	s := f.s

	switch n.Kind {
	case "identifier":
		return f.vars[s.text(n)]
	case "arrow_function", "function_expression", "function_declaration", "method_definition":
		return ""
	case "member_expression", "subscript_expression":
		return f.member(n)
	case "for_statement", "while_statement", "do_statement", "for_in_statement":
		return f.iterate(n)
	case "try_statement", "switch_statement":
		return f.alternate(n)
	case "statement_block":
		defer func() { f.guards = nil }()
	case "if_statement":
		return f.branch(n)
	case "new_expression":
		if f.construct(n) != nil {
			return ""
		}

		if s.builtinGlobal(n.Child("constructor")) == "Promise" {
			if cb := firstJS(n.Child("arguments")); cb != nil {
				return f.follow(n, s, cb, nil)
			}
		}
	case "call_expression":
		return f.invoke(n)
	case "variable_declarator":
		f.invalidate(n.Child("name"))
		f.bind(n.Child("name"), f.eval(n.Child("value")))

		return ""
	case "unary_expression":
		f.observeDelete(n)
	case "update_expression":
		f.guards = nil
	case "augmented_assignment_expression":
		f.guards = nil
		lhs := n.Child("left")
		v := f.x.combine(f.eval(lhs), f.eval(n.Child("right")))
		f.assign(lhs, v)
		f.guards = nil

		return v
	case "assignment_expression":
		f.guards = nil
		f.assign(n.Child("left"), f.eval(n.Child("right")))

		return ""
	}

	value := ""

	for _, c := range n.Children {
		if v := f.eval(c); v != "" {
			value = f.x.combine(value, v)
		}
	}

	if n.Kind == "return_statement" {
		f.result = f.x.combine(f.result, value)
	}

	return value
}

func containsThrow(n *jsNode) bool {
	if n == nil {
		return false
	}

	if n.Kind == "throw_statement" {
		return true
	}

	if n.Kind == "statement_block" {
		for _, c := range n.Children {
			if c.Kind == "throw_statement" {
				return true
			}
		}
	}

	return false
}

func (f *frame) invoke(n *jsNode) string {
	s := f.s

	fn := n.Child("function")
	if fn == nil {
		return ""
	}

	args := jsArgs(n.Child("arguments"))

	values := make([]string, len(args))
	for i, a := range args {
		values[i] = f.eval(a)
	}

	if cb, ok := f.callbacks[s.text(fn)]; ok {
		return f.forward(n, cb, values, args)
	}

	receiver := fn.Child("object")
	f.observeEffect(n, fn, receiver, values)

	method := s.text(fn.Child("property"))

	target, opts := s.callTargets(fn)
	if opts.multiple(target) {
		return f.invokeChoices(n, values, opts)
	}

	binding := s.imports[target]

	if receiver != nil {
		if result, ok := f.processOrHandle(n, receiver, method, values); ok {
			return result
		}

		if obj := f.object(receiver); obj != nil {
			return f.method(obj, n, method, values)
		}

		v := f.eval(receiver)

		if f.x.handle(v) && isHandleOperation(method) {
			return f.access(n, method, []string{v})
		}

		if result, ok := f.builtinCall(n, receiver, method, v, args, values); ok {
			return result
		}

		if preservesText(method) && v != "" && s.imports[s.resolve(receiver)] == "" {
			f.cause(n, "unverified_receiver")
			return f.x.combine(v, f.x.combine(values...))
		}

		if (method == "map" || method == "forEach") && len(args) > 0 {
			if cb := s.resolve(args[0]); cb != nil {
				f.cause(n, "unverified_receiver")
				return f.follow(n, s, cb, []string{v})
			}
		}

		if s.text(receiver.Child("property")) == "promises" {
			receiver = receiver.Child("object")
		}

		binding = s.imports[s.resolve(receiver)]
	}

	module, name, _ := strings.Cut(binding, "#")
	module = strings.TrimPrefix(module, "node:")

	if method != "" {
		name = method
	}

	return f.invokeModule(n, target, module, method, name, args, values)
}

func (f *frame) invokeModule(n, target *jsNode, module, method, name string, args []*jsNode, values []string) string {
	s := f.s
	if module == "fs" && name == "open" && len(args) >= 3 {
		return f.openCallback(n, args, values)
	}

	if module == "fs" && name == "close" {
		f.access(n, name, values)
		f.callbacksFor(n, module, method, args)

		return ""
	}

	f.callbacksFor(n, module, method, args)

	if s.left <= 0 {
		f.x.left = 0
	}

	return f.dispatch(n, target, module, name, values)
}

func (f *frame) dispatch(n, target *jsNode, module, name string, values []string) string {
	s := f.s

	switch module {
	case "fs", "fs/promises":
		return f.access(n, name, values)
	case "process":
		if name == "chdir" {
			return f.access(n, name, values)
		}

		if name == "cwd" {
			return f.x.directoryOrigin()
		}
	case "url":
		if name == "pathToFileURL" || name == "fileURLToPath" {
			return f.x.combine(values...)
		}
	case "path", "path/posix", "path/win32":
		return f.x.combine(values...)
	case "":
		if target != nil && target.Child("body") != nil {
			return f.follow(n, s, target, values)
		}
	default:
		if other, decl := f.x.graph.target(s, module, name); decl != nil {
			return f.follow(n, other, decl, values)
		}

		if strings.HasPrefix(module, ".") {
			f.cause(n, "module_target")
		}
	}

	origins := f.x.combine(values...)
	if origins != "" {
		f.cause(n, "call_effect")
	}

	return origins
}

func (f *frame) follow(n *jsNode, s *script, fn *jsNode, args []string) string {
	return f.x.call(s, fn, args, append(f.via, f.s.ref(n)), f, f, jsArgs(n.Child("arguments")))
}

func (f *frame) access(n *jsNode, name string, values []string) string {
	name = strings.TrimSuffix(name, "Sync")
	switch name {
	case "chdir", "close", "fchmod", "fchown", "futimes", "utimes", "fsync", "fdatasync", "sync", "datasync", "readv", "writev", "read", "write", "readFile", "writeFile", "appendFile", "rename", "copyFile", "unlink", "rm", "rmdir", "mkdir", "readdir", "stat", "lstat", "realpath", "access", "open", "createReadStream", "createWriteStream", "truncate", "link", "symlink", "cp", "readlink", "chmod", "chown", "opendir", "ftruncate", "fstat":
	default:
		f.cause(n, "fs_operation")
		return ""
	}

	if len(f.x.tool.FileAccess) >= 256 {
		f.cause(n, "operation_limit")
		return ""
	}

	op := report.FileAccess{Operation: name, Location: f.s.ref(n), Via: slices.Clone(f.via)}
	if len(values) > 0 {
		op.Sources, op.ParameterSHA256, op.Descriptor = f.x.sources(values[0])
		f.checks(&op, values[0], n, 0)
	}

	switch name {
	case "rename", "copyFile", "link", "symlink", "cp":
		if len(values) > 1 {
			op.Destinations, op.DestinationSHA256, _ = f.x.sources(values[1])
			f.checks(&op, values[1], n, 1)
		}
	}

	f.lifecycle(n, &op, values)

	op.Access = accessMode(name)

	op.Requirements = runtimeFacts(op)
	if !slices.ContainsFunc(f.x.tool.FileAccess, func(v report.FileAccess) bool {
		return slices.Equal(v.PriorClose, op.PriorClose) && slices.Equal(v.DirectoryChanges, op.DirectoryChanges) && slices.Equal(v.Validations, op.Validations) && v.Location == op.Location && v.Operation == op.Operation && slices.Equal(v.Via, op.Via) && slices.Equal(v.Sources, op.Sources) && slices.Equal(v.Destinations, op.Destinations) && slices.Equal(v.Guards, op.Guards) && (v.Descriptor == op.Descriptor || v.Descriptor != nil && op.Descriptor != nil && *v.Descriptor == *op.Descriptor)
	}) {
		f.x.tool.FileAccess = append(f.x.tool.FileAccess, op)
	}

	if name == "open" && len(values) > 0 {
		if f.x.opened == nil {
			f.x.opened = map[string]report.SourceRef{}
		}

		key := "@" + identifierHash(fmt.Sprint(op.Location, op.Via))
		f.x.opened[key] = op.Location

		return f.x.combine(values[0], key)
	}

	if len(values) > 0 && name == "realpath" {
		return values[0]
	}

	return ""
}

func (f *frame) parameters(fn *jsNode, args []string, parent *frame, actual []*jsNode) {
	params := jsArgs(fn.Child("parameters"))
	if p := fn.Child("parameter"); p != nil {
		params = []*jsNode{p}
	}

	for i, p := range params {
		original := p
		if v := p.Child("pattern"); v != nil {
			p = v
		}

		if i < len(args) {
			f.bind(p, args[i])

			if f.instance != nil && f.s.text(fn.Child("name")) == "constructor" && original.Child("pattern") != nil && hasModifier(original) {
				f.instance.fields[f.s.text(p)] = args[i]
			}
		} else {
			f.bind(p, "")
		}

		if parent != nil && i < len(actual) {
			if cb, ok := parent.callbacks[parent.s.text(actual[i])]; ok {
				f.callbacks[f.s.text(p)] = cb
				continue
			}

			a := parent.s.choices(actual[i])
			if targets := a.functions(); len(targets) > 0 {
				f.callbacks[f.s.text(p)] = callback{parent, targets, a.unknown || len(targets) != len(a.nodes)}
			}
		}
	}
}

func (f *frame) condition(n *jsNode) {
	if test := n.Child("condition"); test != nil && len(f.x.tool.Conditions) < 32 && containsThrow(n.Child("consequence")) {
		ref := f.s.ref(test)
		if !slices.Contains(f.x.tool.Conditions, ref) {
			f.x.tool.Conditions = append(f.x.tool.Conditions, ref)
		}
	}
}

func (f *frame) callbacksFor(n *jsNode, module, method string, args []*jsNode) {
	s := f.s

	if module == "fs" || module == "fs/promises" || method == "then" || method == "catch" || method == "finally" {
		for _, a := range args {
			opts := s.choices(a)

			targets := opts.functions()
			if len(targets) > 0 && (opts.unknown || len(targets) != len(opts.nodes)) {
				f.cause(n, "callback_target")
			}

			for _, cb := range targets {
				f.follow(n, s, cb, nil)
			}
		}
	}
}

func (f *frame) member(n *jsNode) string {
	s := f.s
	if f.instance != nil && s.text(n.Child("object")) == "this" {
		return f.instance.fields[f.fieldKey(n)]
	}

	v := f.eval(n.Child("object"))
	if v == "*" {
		if idx := n.Child("index"); idx != nil && idx.Kind == "string" {
			return identifierHash(s.key(idx))
		}

		return identifierHash(s.text(n.Child("property")))
	}

	return v
}

func (f *frame) cause(n *jsNode, reason string) { f.x.cause(f.s, n, f.via, reason) }
func (x *fsTrace) cause(s *script, n *jsNode, via []report.SourceRef, reason string) {
	x.recordCause(s.ref(n), via, reason)
}

func (x *fsTrace) recordCause(ref report.SourceRef, via []report.SourceRef, reason string) {
	for _, v := range x.tool.Causes {
		if v.Reason == reason && v.Location == ref && slices.Equal(v.Via, via) {
			return
		}
	}

	x.traceCost += len(via) + 1
	if x.traceCost > 128*25 {
		x.limited = true
		return
	}

	x.tool.Causes = append(x.tool.Causes, report.TraceCause{Location: ref, Reason: reason, Via: slices.Clone(via)})
}

func (x *fsTrace) cache(key visit, result string, via []report.SourceRef, start int) {
	summary := callSummary{result: result}

	for _, c := range x.tool.Causes[start:] {
		if len(c.Via) < len(via) || !slices.Equal(c.Via[:len(via)], via) {
			return
		}

		c.Via = c.Via[len(via):]
		summary.causes = append(summary.causes, c)
	}

	x.memo[key] = summary
}

func (x *fsTrace) finish(h handlerLink) {
	if x.left <= 0 {
		x.issue(h.s, h.fn, "filesystem_limit")
	}

	if x.limited {
		x.issue(h.s, h.fn, "trace_limit")
	}

	if slices.ContainsFunc(x.tool.Causes, func(c report.TraceCause) bool { return c.Reason == "effect_limit" }) {
		x.issue(h.s, h.fn, "effect_limit")
	}

	if slices.ContainsFunc(x.tool.Causes, func(c report.TraceCause) bool { return c.Reason != "effect_limit" }) {
		if len(x.tool.FileAccess) > 0 {
			x.issue(h.s, h.fn, "unresolved_path_flow")
		} else {
			ref := h.s.ref(h.fn)
			h.s.r.recordGap(report.AnalysisGap{Area: "capabilities", Check: "call", Reason: "unresolved_call_effect", Path: ref.Path, Start: ref.ByteStart, End: ref.ByteEnd, Review: true})
		}
	}

	if len(x.tool.FileAccess) > 0 {
		x.issue(h.s, h.fn, "runtime_roots_and_permissions")
	}
}

func (f *frame) forward(n *jsNode, cb callback, values []string, args []*jsNode) string {
	var result string
	for _, target := range cb.targets {
		result = f.x.combine(result, f.x.call(cb.frame.s, target, values, append(f.via, f.s.ref(n)), cb.frame, f, args))
	}

	if cb.unknown {
		f.cause(n, "callback_target")
		result = f.x.combine(result, f.x.combine(values...))
	}

	return result
}

func (f *frame) callbackKey(actual []*jsNode) string {
	var key strings.Builder

	for i, a := range actual {
		if cb, ok := f.callbacks[f.s.text(a)]; ok {
			fmt.Fprintf(&key, ":%d:%p:%t:%p", i, cb.frame, cb.unknown, cb.targets)
			continue
		}

		choices := f.s.choices(a)
		for _, v := range choices.functions() {
			fmt.Fprintf(&key, ":%d:%p:%t", i, v, choices.unknown)
		}
	}

	return key.String()
}

func (s *script) callTargets(fn *jsNode) (*jsNode, alternatives) {
	if fn.Kind != "identifier" {
		return s.resolve(fn), alternatives{}
	}

	a := s.choices(fn)
	if len(a.nodes) == 1 && !a.unknown {
		return a.nodes[0], a
	}

	return nil, a
}

// Keep the same aggregate evidence budget as 128 full-depth traces.
// Group by expression after computing summaries, so memoization sees all routes.
func (x *fsTrace) groupCauses() {
	type site struct {
		ref    report.SourceRef
		reason string
	}

	index := map[site]int{}

	var grouped []report.TraceCause

	for _, c := range x.tool.Causes {
		key := site{c.Location, c.Reason}
		if j, ok := index[key]; ok {
			grouped[j].OtherRoutes = append(grouped[j].OtherRoutes, report.CallRoute{Via: c.Via})
			continue
		}

		index[key] = len(grouped)
		grouped = append(grouped, c)
	}

	x.tool.Causes = grouped
}
