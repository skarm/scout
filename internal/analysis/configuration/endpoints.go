package configuration

import (
	"strings"

	"github.com/skarm/scout/report"
)

type wrapper struct {
	server, fn, write *jsNode
	conditions        []report.SourceRef
}

func (s *script) indexWrappers() {
	for _, w := range s.writes {
		lhs := w.Child("left")
		if s.text(lhs.Child("property")) != "registerTool" {
			continue
		}

		server := s.server(s.resolve(lhs.Child("object")))
		if server == nil {
			continue
		}

		fn := s.resolve(w.Child("right"))
		if fn == nil || fn.Child("body") == nil {
			s.gap(w, "unknown_wrapper")
			continue
		}

		v := wrapper{server: server, fn: fn, write: w}
		s.removals(fn, &v)
		s.wrappers = append(s.wrappers, v)
	}
}

func (s *script) removals(n *jsNode, w *wrapper) {
	if !s.step() {
		return
	}

	if n.Kind == "if_statement" && n.Child("condition") != nil {
		for _, c := range s.calls {
			if !s.step() {
				return
			}

			if c.Start >= n.Start && c.End <= n.End && s.text(c.Child("function").Child("property")) == "remove" {
				obj := s.resolve(c.Child("function").Child("object"))
				if obj == nil || obj.Kind != "call_expression" || s.receiver(s.resolve(obj.Child("function"))) != w.server {
					continue
				}

				w.conditions = append(w.conditions, s.ref(n.Child("condition")))

				break
			}
		}
	}

	for _, c := range n.Children {
		s.removals(c, w)
	}
}

func (s *script) forwarded(server, n *jsNode, args []*jsNode) bool {
	for _, w := range s.wrappers {
		if w.server != server || n.Start < w.fn.Start || n.End > w.fn.End {
			continue
		}

		params := jsArgs(w.fn.Child("parameters"))
		if len(params) < 2 || len(args) < 3 {
			continue
		}

		same := true

		for i, p := range params[:2] {
			if pat := p.Child("pattern"); pat != nil {
				p = pat
			}

			owner := s.owner(p)
			if owner == nil || owner != s.owner(args[i]) || len(owner.changed[s.text(p)]) > 0 || args[i].Kind != "identifier" || s.text(p) != s.text(args[i]) {
				same = false
			}
		}

		if same {
			return true
		}
	}

	return false
}

func (s *script) decorate(server, n *jsNode, t *report.Registration) {
	for _, w := range s.wrappers {
		if w.server == server && w.write.End <= n.Start {
			t.Wrappers = append(t.Wrappers, s.ref(w.write))
			t.RemovalConditions = append(t.RemovalConditions, w.conditions...)
		}
	}
}

func (g *fsGraph) endpoints(r *Registrations) {
	for _, s := range r.scripts {
		for _, n := range s.calls {
			if !s.step() {
				break
			}

			g.linkCall(s, n)
		}

		for _, w := range s.writes {
			lhs := w.Child("left")
			if s.text(lhs.Child("property")) == "oninitialized" && s.server(s.resolve(baseReceiver(s, lhs))) != nil {
				s.addEndpoint(w, "oninitialized", w.Child("right"), nil)
			}
		}
	}
}

func baseReceiver(s *script, fn *jsNode) *jsNode {
	obj := fn.Child("object")
	if s.text(obj.Child("property")) == "server" {
		return obj.Child("object")
	}

	return obj
}

func (s *script) linkEndpoints(fn, param, server *jsNode) {
	for _, c := range s.calls {
		if !s.step() {
			break
		}

		if c.Start < fn.Start || c.End > fn.End {
			continue
		}

		receiver := baseReceiver(s, c.Child("function"))
		if receiver != nil && s.text(receiver) == s.text(param) && s.owner(receiver) == s.owner(param) {
			method := s.text(c.Child("function").Child("property"))
			if method == "registerTool" || method == "tool" {
				s.registerOn(c, c.Child("function"), server)
			} else {
				s.endpoint(c)
			}
		}
	}
}

func (s *script) owner(n *jsNode) *scope {
	for sc := s.scopes[n]; sc != nil; sc = sc.parent {
		if _, ok := sc.values[s.text(n)]; ok {
			return sc
		}
	}

	return nil
}

func (s *script) endpoint(n *jsNode) {
	name := s.text(n.Child("function").Child("property"))
	args := jsArgs(n.Child("arguments"))

	switch name {
	case "registerResource", "resource", "registerPrompt", "prompt", "setRequestHandler", "setNotificationHandler":
		if len(args) < 2 {
			s.gap(n, "endpoint_arguments")
			return
		}

		s.addEndpoint(n, name, args[len(args)-1], args[0])
	case "registerCapabilities", "sendResourceUpdated", "listRoots", "close", "connect":
		s.addEndpoint(n, name, nil, firstJS(n.Child("arguments")))
	}
}

func (s *script) addEndpoint(n *jsNode, kind string, handler, target *jsNode) {
	if len(s.r.tools) >= 1024 {
		s.gap(n, "endpoint_limit")
		return
	}

	t := report.Registration{Kind: kind, Location: s.ref(n)}
	for _, prior := range s.r.tools {
		if prior.Location == t.Location && prior.Kind == kind {
			return
		}
	}

	if target != nil {
		ref := s.ref(target)

		t.Target = &ref
		if v := s.resolve(target); v != nil && v.Kind == "string" {
			t.NameSHA256 = identifierHash(s.key(v))
		}
	}

	if handler != nil {
		if fn := s.resolve(handler); fn != nil && fn.Child("body") != nil {
			r := s.ref(fn)
			t.Handler = &r
			s.r.handlers = append(s.r.handlers, handlerLink{s, fn, len(s.r.tools)})
		} else {
			s.gap(handler, "endpoint_handler")
		}
	}

	s.r.tools = append(s.r.tools, t)
}

func (g *fsGraph) linkCall(s *script, n *jsNode) {
	fn := n.Child("function")
	if fn == nil {
		return
	}

	if fn.Kind == "member_expression" {
		switch s.text(fn.Child("property")) {
		case "registerResource", "resource", "registerPrompt", "prompt", "setRequestHandler", "setNotificationHandler", "registerCapabilities", "sendResourceUpdated", "listRoots", "close", "connect":
			if s.server(s.resolve(baseReceiver(s, fn))) != nil {
				s.endpoint(n)
			}
		}

		return
	}

	target := s.resolve(fn)

	m := s
	if module, name, ok := strings.Cut(s.imports[target], "#"); ok {
		m, target = g.target(s, module, name)
	}

	if target == nil || target.Kind != "function_declaration" {
		return
	}

	params := jsArgs(target.Child("parameters"))
	for i, arg := range jsArgs(n.Child("arguments")) {
		if i >= len(params) {
			break
		}

		var server *jsNode

		opts := s.choices(arg)
		for _, candidate := range opts.nodes {
			if s.server(candidate) != nil {
				server = candidate
				break
			}
		}

		if server == nil {
			continue
		}

		p := params[i]
		if pat := p.Child("pattern"); pat != nil {
			p = pat
		}

		if s == m {
			m.linkArguments(target, jsArgs(n.Child("arguments")), params)
		}

		if opts.unknown || len(opts.nodes) > 1 {
			s.gap(arg, "conditional_server")
		}

		m.linkEndpoints(target, p, server)
	}
}

func (s *script) linkArguments(fn *jsNode, args, params []*jsNode) {
	if s.actuals == nil {
		s.actuals = map[*jsNode]*jsNode{}
	}

	for i, arg := range args {
		if i >= len(params) {
			break
		}

		v := s.resolve(arg)
		if v == nil || v.Kind != "new_expression" {
			continue
		}

		p := params[i]
		if prev, exists := s.actuals[p]; exists && prev != v {
			s.actuals[p] = nil
			s.gap(fn, "ambiguous_instance")

			continue
		}

		s.actuals[p] = v
	}
}
