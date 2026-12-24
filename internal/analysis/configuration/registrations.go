package configuration

import (
	"context"

	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

type (
	jsNode        = scriptsyntax.Node
	Registrations struct {
		imports     []report.ImportEvidence
		captures    []report.CapturedBinding
		environment []report.SchemaField
		scripts     []*script
		seenGaps    map[report.AnalysisGap]struct{}
		omitted     int
		handlers    []handlerLink
		tools       []report.Registration
		gaps        []report.AnalysisGap
		hits        map[string]map[string][]check.Match
	}
)

func (r Registrations) Report(a *report.Assessment) {
	a.Imports = r.imports
	a.Captures = r.captures

	a.EnvironmentReads = r.environment
	for range r.environment {
		a.Observe("environment_inputs", true)
	}

	a.Omitted += r.omitted
	a.OmittedReview += r.omitted

	for _, t := range r.tools {
		if t.Kind == "" {
			a.Registrations = append(a.Registrations, t)
		} else {
			a.Endpoints = append(a.Endpoints, t)
		}

		a.Observe("mcp_registration", true)
	}

	for _, g := range r.gaps {
		a.Missing(g)
	}
}

type sourceCheck struct {
	check.Analyzer
	hits map[string][]check.Match
}

func (s sourceCheck) AppliesTo(d document.File) bool {
	return s.Analyzer.AppliesTo(d) || s.hits[d.Artifact().Metadata().Path] != nil
}

func (s sourceCheck) Find(ctx context.Context, d document.File, limit int) (out check.Result, err error) {
	if s.Analyzer.AppliesTo(d) {
		out, err = s.Analyzer.Find(ctx, d, limit)
	}

	for _, m := range s.hits[d.Artifact().Metadata().Path] {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}

		if len(out.Matches) >= limit {
			out.Truncated = true
			break
		}

		out.Matches = append(out.Matches, m)
	}

	return out, err
}

type scope struct {
	boundary *jsNode
	changed  map[string][]*jsNode
	parent   *scope
	values   map[string]*jsNode
}
type script struct {
	varNodes         map[*jsNode]bool
	borrows          map[callbackBinding]bool
	instanceFields   map[*jsNode]*fieldInventory
	classMethods     map[*jsNode]*jsNode
	indirectBindings bool
	uses             map[callbackBinding]collectionUses
	recordUses       map[*jsNode]map[callbackBinding][]recordUse
	methodArrays     map[projectionKey]bool
	projectedArrays  map[[2]*jsNode]bool
	records          map[callbackBinding]recordBinding
	refs             map[*jsNode]report.SourceRef
	importIndex      map[*jsNode]int
	graph            *fsGraph
	asyncDepth       int
	propertyWrites   map[mutationIdentity]map[string]bool
	mutations        map[string]bool
	types            map[*jsNode]string
	reachingCache    map[*jsNode][]*jsNode
	invariants       map[*jsNode]bool
	targets          map[*jsNode]bool
	recorded         map[*jsNode]bool
	actuals          map[*jsNode]*jsNode
	writes           []*jsNode
	wrappers         []wrapper
	flow             *scriptsyntax.Flow
	resolving        map[*jsNode]bool
	root             *jsNode
	inParams         map[*jsNode]bool
	ctx              context.Context
	d                document.File
	u                document.Unit
	r                *Registrations
	scopes           map[*jsNode]*scope
	imports          map[*jsNode]string
	namespaces       map[*jsNode]bool
	calls            []*jsNode
	seen             map[*jsNode]map[string]report.SourceRef
	left             int
}

func SourceTools(ctx context.Context, docs []document.File, checks []check.Analyzer, quota uint64, extraction report.ExtractionReport) Registrations {
	r := Registrations{hits: map[string]map[string][]check.Match{}}

	remaining := int(min(quota, uint64(1<<20)))

	for _, d := range docs {
		for _, u := range d.Units() {
			tree, ok := u.Tree.(scriptsyntax.Tree)
			if !ok || tree.Root == nil || u.Origin != "file" || ctx.Err() != nil {
				continue
			}

			s := &script{root: tree.Root, inParams: map[*jsNode]bool{}, ctx: ctx, d: d, u: u, r: &r, scopes: map[*jsNode]*scope{}, imports: map[*jsNode]string{}, seen: map[*jsNode]map[string]report.SourceRef{}, left: min(remaining, 100000)}
			if !s.sdk(tree.Root) {
				continue
			}

			start := s.left
			s.index(tree.Root, nil)
			r.scripts = append(r.scripts, s)
			s.indexWrappers()

			for _, n := range s.calls {
				if !s.step() {
					break
				}

				s.register(n)
			}

			remaining -= start - max(s.left, 0)
			if s.left <= 0 {
				s.gap(tree.Root, "source_limit")
			}
		}
	}

	r.filesystem(ctx, docs, extraction, remaining)

	r.handlers = nil

	r.scripts = nil
	for i, c := range checks {
		if hits := r.hits[c.Rule().ID]; hits != nil {
			checks[i] = sourceCheck{c, hits}
		}
	}

	return r
}

func (s *script) sdk(root *jsNode) bool {
	for _, n := range root.Children {
		if n.Kind == "import_statement" {
			switch s.key(n.Child("source")) {
			case "@modelcontextprotocol/server", "@modelcontextprotocol/sdk/server/mcp.js":
				return true
			}
		}
	}

	return false
}
func (s *script) step() bool { s.left--; return s.left > 0 && s.ctx.Err() == nil }
func (s *script) text(n *jsNode) string {
	if n == nil {
		return ""
	}

	v, _ := scriptsyntax.IdentifierText(n.Kind, s.u.View.Text()[n.Start:n.End])

	return v
}

func (s *script) key(n *jsNode) string {
	v := s.text(n)
	if n != nil && (n.Kind == "string" || n.Kind == "template_string") {
		value, ok := scriptsyntax.Literal(v)
		if !ok {
			s.gap(n, "literal")
		}

		return value
	}

	return v
}

func (s *script) ref(n *jsNode) report.SourceRef {
	if v, ok := s.refs[n]; ok {
		return v
	}

	if s.refs == nil {
		s.refs = map[*jsNode]report.SourceRef{}
	}

	v := s.sourceRef(n)
	// Bound the extra storage independently of input size. A miss always
	// computes the same projection from the immutable source view.
	if len(s.refs) < 2048 {
		s.refs[n] = v
	}

	return v
}

func (s *script) sourceRef(n *jsNode) report.SourceRef {
	at, err := s.u.View.Original(source.Span{Start: n.Start, End: n.End})
	if err != nil {
		return report.SourceRef{}
	}

	m := s.d.Artifact().Metadata()

	return report.SourceRef{Path: m.Path, SHA256: m.SHA256, ByteStart: at.Start, ByteEnd: at.End, SpanSHA256: artifact.Hash([]byte(s.d.Artifact().Content()[at.Start:at.End]))}
}

func (s *script) gap(n *jsNode, reason string) {
	ref := s.ref(n)
	s.r.recordGap(report.AnalysisGap{Area: "mcp_registration", Check: "source", Reason: reason, Path: ref.Path, Start: ref.ByteStart, End: ref.ByteEnd, Review: true})
}

func (r *Registrations) recordGap(g report.AnalysisGap) {
	if _, seen := r.seenGaps[g]; seen {
		return
	}

	if len(r.gaps) >= 1024 {
		r.omitted++
		return
	}

	if r.seenGaps == nil {
		r.seenGaps = map[report.AnalysisGap]struct{}{}
	}

	r.seenGaps[g] = struct{}{}
	r.gaps = append(r.gaps, g)
}

func (s *script) hit(id string, r report.SourceRef, related ...report.SourceRef) {
	if r.Path == "" {
		return
	}

	if s.r.hits[id] == nil {
		s.r.hits[id] = map[string][]check.Match{}
	}

	s.r.hits[id][r.Path] = append(s.r.hits[id][r.Path], check.Match{Start: r.ByteStart, End: r.ByteEnd, Related: related})
}

func (s *script) index(n *jsNode, sc *scope) {
	if !s.step() {
		return
	}

	s.indexDeclaration(n, sc)

	switch n.Kind {
	// Parameters in erased TypeScript signatures do not bind runtime names.
	case "program", "statement_block", "function_declaration", "function_expression", "arrow_function", "method_definition",
		"function_type", "constructor_type", "method_signature", "call_signature", "construct_signature", "function_signature":
		sc = &scope{parent: sc, values: map[string]*jsNode{}, changed: map[string][]*jsNode{}}
		if n.Kind != "statement_block" {
			sc.boundary = n
		} else if sc.parent != nil {
			sc.boundary = sc.parent.boundary
		}
	case "catch_clause":
		sc = &scope{parent: sc, boundary: sc.boundary, values: map[string]*jsNode{}, changed: map[string][]*jsNode{}}

		patternTargets(n.Child("parameter"), func(v *jsNode) { sc.values[s.text(v)] = nil })
	case "formal_parameters":
		for _, c := range n.Children {
			s.inParams[c] = true
		}
	case "unary_expression":
		if s.text(n.Child("operator")) == "delete" {
			s.writes = append(s.writes, n)
		}
	case "assignment_expression", "augmented_assignment_expression", "update_expression", "for_in_statement":
		sc = s.indexWrite(n, sc)
	case "pair_pattern", "shorthand_property_identifier_pattern":
		s.indexObjectBinding(n, sc)
	case "variable_declaration":
		s.indexVarBindings(n, sc)
	case "variable_declarator":
		s.indexRecord(n, sc)
		sc.values[s.text(n.Child("name"))] = n.Child("value")
	case "assignment_pattern":
		if lhs := n.Child("left"); s.inParams[n] && lhs != nil && lhs.Kind == "identifier" {
			sc.values[s.text(lhs)] = n
		}
	case "required_parameter", "optional_parameter":
		sc.values[s.text(n.Child("pattern"))] = n
		if v := n.Child("value"); v != nil {
			sc.values[s.text(n.Child("pattern"))] = n
		}
	case "identifier":
		if n.Field == "parameter" || n.Field == "" && s.inParams[n] {
			sc.values[s.text(n)] = nil
		}
	case "call_expression":
		s.calls = append(s.calls, n)
	case "import_statement":
		s.importNames(n, sc, s.key(n.Child("source")))
	}

	s.scopes[n] = sc
	for _, c := range n.Children {
		s.index(c, sc)
	}

	if n == s.root {
		for _, w := range s.writes {
			s.assignment(w, s.scopes[w])
		}
	}
}

// A var declaration inside a block can reassign a parameter of the
// enclosing function even when the block has its own lexical scope.
func (s *script) indexVarBindings(n *jsNode, sc *scope) {
	for sc.parent != nil && sc.parent.boundary == sc.boundary {
		sc = sc.parent
	}

	for _, decl := range n.Children {
		if decl.Kind != "variable_declarator" {
			continue
		}

		if s.varNodes == nil {
			s.varNodes = map[*jsNode]bool{}
		}

		// Both the declaration and its initializer can be queried by
		// type inference. Neither is block-local for a var binding.
		s.varNodes[decl] = true
		if value := decl.Child("value"); value != nil {
			s.varNodes[value] = true
		}

		patternTargets(decl.Child("name"), func(id *jsNode) {
			name := s.text(id)
			if _, ok := sc.values[name]; ok {
				sc.changed[name] = append(sc.changed[name], decl)
			}
		})
	}
}

func (s *script) importNames(n *jsNode, sc *scope, module string) {
	if n.Kind == "import_clause" || n.Kind == "namespace_import" {
		for _, c := range n.Children {
			if c.Kind == "identifier" {
				sc.values[s.text(c)] = c

				s.imports[c] = module + "#default"
				if n.Kind == "namespace_import" {
					if s.namespaces == nil {
						s.namespaces = map[*jsNode]bool{}
					}

					s.namespaces[c] = true
				}
			}
		}
	}

	if n.Kind == "import_specifier" {
		name := s.text(n.Child("name"))

		alias := s.text(n.Child("alias"))
		if alias == "" {
			alias = name
		}

		sc.values[alias] = n
		s.imports[n] = module + "#" + name
	}

	for _, c := range n.Children {
		s.importNames(c, sc, module)
	}
}

func (s *script) resolve(n *jsNode) *jsNode {
	for i := 0; n != nil && i < 32 && s.step(); i++ {
		switch n.Kind {
		case "identifier", "shorthand_property_identifier":
			if s.imports[n] != "" {
				return n
			}

			n = s.binding(n)
		case "as_expression", "satisfies_expression", "parenthesized_expression", "non_null_expression":
			n = firstJS(n)
		default:
			return n
		}
	}

	return nil
}

func jsArgs(n *jsNode) []*jsNode {
	var a []*jsNode

	if n != nil {
		for _, c := range n.Children {
			switch c.Kind {
			case "(", ")", ",", "comment", "{", "}", "[", "]", ";":
				continue
			}

			// A TypeScript receiver declaration is erased at runtime.
			if n.Kind == "formal_parameters" && len(a) == 0 && c.Kind == "required_parameter" {
				if pattern := c.Child("pattern"); pattern != nil && pattern.Kind == "this" {
					continue
				}
			}

			a = append(a, c)
		}
	}

	return a
}

func firstJS(n *jsNode) *jsNode {
	if a := jsArgs(n); len(a) > 0 {
		return a[0]
	}

	return nil
}

func (s *script) prop(n *jsNode, k string) *jsNode {
	n = s.resolve(n)
	if n == nil {
		return nil
	}

	for _, p := range n.Children {
		if p.Kind == "pair" && s.key(p.Child("key")) == k {
			return p.Child("value")
		}

		if p.Kind == "shorthand_property_identifier" && s.text(p) == k {
			return p
		}
	}

	return nil
}

func (s *script) receiver(fn *jsNode) *jsNode {
	if fn == nil {
		return nil
	}

	if fn.Kind == "call_expression" && s.text(fn.Child("function").Child("property")) == "bind" {
		if s.resolve(firstJS(fn.Child("arguments"))) != s.resolve(fn.Child("function").Child("object").Child("object")) {
			return nil
		}

		fn = fn.Child("function").Child("object")
	}

	method := s.text(fn.Child("property"))
	if method != "registerTool" && method != "tool" {
		return nil
	}

	server := s.resolve(fn.Child("object"))
	if server == nil {
		return s.possibleServer(fn.Child("object"))
	}

	return s.server(server)
}

func (s *script) possibleServer(use *jsNode) *jsNode {
	if use == nil || use.Kind != "identifier" {
		return nil
	}

	name := s.text(use)
	for sc := s.scopes[use]; sc != nil; sc = sc.parent {
		initial, ok := sc.values[name]
		if !ok {
			continue
		}

		if len(sc.changed[name]) == 0 {
			return nil
		}

		if v := s.server(s.resolve(initial)); v != nil {
			return v
		}

		for _, w := range sc.changed[name] {
			if !s.step() {
				return nil
			}

			if v := s.server(s.resolve(w.Child("right"))); v != nil {
				return v
			}
		}

		break
	}

	return nil
}

func (s *script) server(server *jsNode) *jsNode {
	if server == nil || server.Kind != "new_expression" {
		return nil
	}

	switch s.imports[s.resolve(server.Child("constructor"))] {
	case "@modelcontextprotocol/server#McpServer", "@modelcontextprotocol/sdk/server/mcp.js#McpServer":
		return server
	}

	return nil
}

func (s *script) register(n *jsNode) {
	if len(s.r.tools) >= 1024 {
		s.left = 0
		return
	}

	fn := s.resolve(n.Child("function"))

	server := s.receiver(fn)
	if server == nil {
		return
	}

	s.registerOn(n, fn, server)
}

func (s *script) registerOn(n, fn, server *jsNode) {
	if len(s.r.tools) >= 1024 {
		s.gap(n, "source_limit")
		return
	}

	for _, id := range []string{ruleMC003, ruleMC004, ruleTC001} {
		path := s.d.Artifact().Metadata().Path
		if s.r.hits[id] == nil {
			s.r.hits[id] = map[string][]check.Match{}
		}

		if s.r.hits[id][path] == nil {
			s.r.hits[id][path] = []check.Match{}
		}
	}

	args := jsArgs(n.Child("arguments"))
	if len(args) < 2 {
		s.gap(n, "arguments")
		return
	}

	if s.forwarded(server, n, args) {
		return
	}

	name := s.resolve(args[0])
	if name == nil || (name.Kind != "string" && name.Kind != "template_string") || s.key(name) == "" || len(s.key(name)) > 128 {
		s.gap(n, "dynamic_name")
		s.configuration(fn, args, &report.Registration{})

		return
	}

	t := report.Registration{NameSHA256: identifierHash(s.key(name)), Location: s.ref(args[0])}
	s.decorate(server, n, &t)
	s.collision(server, t)

	handler := s.resolve(args[len(args)-1])
	if handler != nil && (handler.Kind == "function_declaration" || handler.Kind == "arrow_function" || handler.Kind == "function_expression") {
		r := s.ref(handler)
		t.Handler = &r
		s.r.handlers = append(s.r.handlers, handlerLink{s, handler, len(s.r.tools)})
	} else {
		s.gap(n, "handler")
	}

	s.configuration(fn, args, &t)
	s.r.tools = append(s.r.tools, t)
}

func (s *script) collision(server *jsNode, t report.Registration) {
	if s.seen[server] == nil {
		s.seen[server] = map[string]report.SourceRef{}
	}

	if prior, ok := s.seen[server][t.NameSHA256]; ok {
		s.hit(ruleTC001, t.Location, prior)
	} else {
		s.seen[server][t.NameSHA256] = t.Location
	}
}

func (s *script) configuration(fn *jsNode, args []*jsNode, t *report.Registration) {
	cfg := s.resolve(args[1])
	if cfg == nil {
		s.gap(args[1], "configuration")
	} else {
		if cfg.Kind != "object" && s.text(fn.Child("property")) != "tool" {
			s.gap(cfg, "dynamic_configuration")
		}

		for _, p := range cfg.Children {
			if p.Kind == "spread_element" || p.Child("key") != nil && p.Child("key").Kind == "computed_property_name" {
				s.gap(p, "configuration_member")
			}
		}

		if hint := s.prop(s.prop(cfg, "annotations"), "readOnlyHint"); hint != nil && (hint.Kind == "true" || hint.Kind == "false") {
			v := hint.Kind == "true"
			t.ReadOnlyHint = &v
		}

		input := s.prop(cfg, "inputSchema")
		if s.text(fn.Child("property")) == "tool" && len(args) > 2 {
			input = cfg
			if cfg.Kind == "string" {
				input = nil
				if len(args) > 3 {
					input = args[2]
				}
			}
		}

		s.schema(input, &t.Input, true, 0)
		s.schema(s.prop(cfg, "outputSchema"), &t.Output, false, 0)
	}
}

func identifierHash(name string) string {
	if name == "" {
		return ""
	}

	return artifact.Hash([]byte(name))
}

func (s *script) assignment(n *jsNode, sc *scope) {
	target := n.Child("left")
	if n.Kind == "update_expression" {
		target = n.Child("argument")
	}

	if target == nil || target.Kind != "identifier" {
		s.patternWrites(target, n)
		return
	}

	name := s.text(target)
	for parent := sc; parent != nil; parent = parent.parent {
		if _, ok := parent.values[name]; ok {
			parent.changed[name] = append(parent.changed[name], n)
			return
		}
	}
}

func (s *script) binding(n *jsNode) *jsNode {
	name := s.text(n)
	for sc := s.scopes[n]; sc != nil; sc = sc.parent {
		v, ok := sc.values[name]
		if !ok {
			continue
		}

		if len(sc.changed[name]) == 0 && v != nil && (v.Kind == "required_parameter" || v.Kind == "optional_parameter") {
			if arg, found := s.actuals[v]; found {
				return arg
			}

			if v.Child("value") == nil {
				return nil
			}
		}

		if len(sc.changed[name]) == 0 {
			return v
		}

		return s.reaching(n, v, sc.changed[name])
	}

	return nil
}

func (s *script) reaching(n, initial *jsNode, writes []*jsNode) *jsNode {
	if s.flow == nil {
		s.flow = scriptsyntax.NewFlow(s.root, s.step)
		s.resolving = map[*jsNode]bool{}
	}

	if s.resolving[n] || len(s.resolving) >= 32 {
		return nil
	}

	s.resolving[n] = true
	defer delete(s.resolving, n)

	defs, ok := s.possibleWrites(n, initial, writes)
	if !ok {
		s.gap(n, "binding_flow_unknown")
		return nil
	}

	var result *jsNode

	for i, w := range defs {
		v := initial

		if w != nil {
			if w.Kind != "assignment_expression" || w.Child("left").Kind != "identifier" {
				s.gap(n, "ambiguous_binding")
				return nil
			}

			v = w.Child("right")
		}

		if len(defs) == 1 {
			return v
		}

		v = s.resolve(v)
		if v == nil {
			s.gap(n, "ambiguous_binding")
			return nil
		}

		if i > 0 && v != result && !(result != nil && v.Kind == "string" && result.Kind == "string" && s.key(v) == s.key(result)) {
			s.gap(n, "ambiguous_binding")
			return nil
		}

		result = v
	}

	return result
}
