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

	graph.endpoints(r)

	for _, d := range docs {
		if s := graph.modules[graph.addresses[d.Artifact().Metadata().Path]]; s != nil && s.left <= 0 {
			s.gap(s.root, "source_limit")
		}
	}

	for _, h := range r.handlers {
		x := fsTrace{memo: map[visit]string{}, graph: &graph, tool: &r.tools[h.index], visited: map[visit]bool{}, left: remaining}
		x.call(h.s, h.fn, []string{"*"}, nil, nil, nil)

		remaining = x.left
		if x.left <= 0 {
			x.issue(h.s, h.fn, "filesystem_limit")
		}

		if x.unknown {
			x.issue(h.s, h.fn, "unresolved_path_flow")
		}

		if len(x.tool.FileAccess) > 0 {
			x.issue(h.s, h.fn, "runtime_roots_and_permissions")
		}
	}
}

type visit struct {
	fn   *jsNode
	args string
}
type fsTrace struct {
	memo    map[visit]string
	graph   *fsGraph
	tool    *report.Registration
	visited map[visit]bool
	left    int
	unknown bool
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
	frame *frame
	fn    *jsNode
}
type frame struct {
	instances map[*jsNode]*instance
	instance  *instance
	x         *fsTrace
	s         *script
	vars      map[string]string
	via       []report.SourceRef
	result    string
	callbacks map[string]callback
}

func (x *fsTrace) call(s *script, fn *jsNode, args []string, via []report.SourceRef, parent *frame, actual []*jsNode) (result string) {
	if fn == nil || fn.Child("body") == nil {
		return ""
	}

	if len(via) > 24 || x.left <= 0 {
		x.unknown = true
		return ""
	}

	key := visit{fn, strings.Join(args, "\x00")}

	if parent != nil {
		for _, a := range actual {
			if v := parent.s.resolve(a); v != nil && v.Child("body") != nil {
				key.args += fmt.Sprintf(":%p", v)
			}
		}
	}

	if v, ok := x.memo[key]; ok {
		return v
	}

	if x.visited[key] {
		x.unknown = true
		return ""
	}

	x.visited[key] = true
	defer delete(x.visited, key)
	defer func() {
		if fn.Kind == "function_declaration" {
			x.memo[key] = result
		}
	}()

	f := frame{instances: map[*jsNode]*instance{}, x: x, s: s, vars: map[string]string{}, via: via, callbacks: map[string]callback{}}
	if parent != nil && (fn.Kind == "method_definition" || fn.Kind == "arrow_function") {
		f.instance = parent.instance
	}

	if parent != nil && parent.s == s && (fn.Kind == "arrow_function" || fn.Kind == "function_expression") {
		f.vars = maps.Clone(parent.vars)
		f.instances = maps.Clone(parent.instances)
	}

	f.parameters(fn, args, parent, actual)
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
				f.vars[f.s.text(p.Child("value"))] = f.s.key(p.Child("key"))
			case "shorthand_property_identifier_pattern":
				f.vars[f.s.text(p)] = f.s.text(p)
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

	f.x.left--
	s := f.s

	switch n.Kind {
	case "identifier":
		return f.vars[s.text(n)]
	case "arrow_function", "function_expression", "function_declaration", "method_definition":
		return ""
	case "member_expression", "subscript_expression":
		return f.member(n)
	case "if_statement":
		f.condition(n)
	case "new_expression":
		if f.construct(n) != nil {
			return ""
		}

		if s.text(n.Child("constructor")) == "Promise" {
			if cb := firstJS(n.Child("arguments")); cb != nil {
				return f.follow(n, s, cb, nil)
			}
		}
	case "call_expression":
		return f.invoke(n)
	case "variable_declarator":
		f.bind(n.Child("name"), f.eval(n.Child("value")))
		return ""
	case "assignment_expression":
		f.assign(n.Child("left"), f.eval(n.Child("right")))
		return ""
	}

	value := ""

	for _, c := range n.Children {
		if v := f.eval(c); v != "" {
			if value != "" && value != v {
				f.x.unknown = true
			}

			value = v
		}
	}

	if n.Kind == "return_statement" {
		if f.result != "" && f.result != value {
			f.x.unknown = true
		}

		f.result = value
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
		return f.x.call(cb.frame.s, cb.fn, values, append(f.via, s.ref(n)), cb.frame, args)
	}

	receiver := fn.Child("object")
	method := s.text(fn.Child("property"))
	target := s.resolve(fn)
	binding := s.imports[target]

	if receiver != nil {
		if obj := f.object(receiver); obj != nil {
			return f.method(obj, n, method, values)
		}

		v := f.eval(receiver)

		if (method == "map" || method == "forEach") && len(args) > 0 {
			if cb := s.resolve(args[0]); cb != nil {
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
	case "path", "path/posix", "path/win32":
		for _, v := range values {
			if v != "" {
				return v
			}
		}
	case "":
		if target != nil && target.Child("body") != nil {
			return f.follow(n, s, target, values)
		}
	default:
		if other, decl := f.x.graph.target(s, module, name); decl != nil {
			return f.follow(n, other, decl, values)
		}

		if strings.HasPrefix(module, ".") {
			f.x.unknown = true
		}
	}

	for _, v := range values {
		if v != "" {
			f.x.unknown = true
			break
		}
	}

	return ""
}

func (f *frame) follow(n *jsNode, s *script, fn *jsNode, args []string) string {
	return f.x.call(s, fn, args, append(f.via, f.s.ref(n)), f, jsArgs(n.Child("arguments")))
}

func (f *frame) access(n *jsNode, name string, values []string) string {
	name = strings.TrimSuffix(name, "Sync")
	switch name {
	case "read", "write", "readFile", "writeFile", "appendFile", "rename", "copyFile", "unlink", "rm", "rmdir", "mkdir", "readdir", "stat", "lstat", "realpath", "access", "open", "createReadStream", "createWriteStream", "truncate", "link", "symlink", "cp", "readlink", "chmod", "chown", "opendir", "ftruncate", "fstat":
	default:
		f.x.unknown = true
		return ""
	}

	if len(f.x.tool.FileAccess) >= 256 {
		f.x.unknown = true
		return ""
	}

	op := report.FileAccess{Operation: name, Location: f.s.ref(n), Via: slices.Clone(f.via)}
	if len(values) > 0 {
		op.ParameterSHA256 = identifierHash(values[0])
	}

	switch name {
	case "rename", "copyFile", "link", "symlink", "cp":
		if len(values) > 1 {
			op.DestinationSHA256 = identifierHash(values[1])
		}
	}

	f.x.tool.FileAccess = append(f.x.tool.FileAccess, op)

	if len(values) > 0 && (name == "realpath" || name == "open") {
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

			if cb := parent.s.resolve(actual[i]); cb != nil && cb.Child("body") != nil {
				f.callbacks[f.s.text(p)] = callback{parent, cb}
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
			if cb := s.resolve(a); cb != nil && cb.Child("body") != nil {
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
			return s.key(idx)
		}

		return s.text(n.Child("property"))
	}

	return v
}
