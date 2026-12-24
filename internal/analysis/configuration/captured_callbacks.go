package configuration

import (
	"maps"
	"slices"
	"strings"
)

// Exported factories may have other callers outside the capture. A known
// option literal adds a possible effect, never a proof of exhaustive dispatch.
func (f *frame) capturedCallbacks(call, receiver *jsNode, method string, values []string) (string, bool) {
	if method == "" || receiver.Kind != "identifier" || f.x.graph == nil {
		return "", false
	}

	factory, slot := f.s.capturedParameter(receiver)
	if slot < 0 {
		return "", false
	}

	g := f.x.graph

	var result string

	if g.factories == nil {
		f.indexFactories()
	}

	sites := g.factories[factory]
	if len(sites) > 0 {
		f.cause(receiver, "parameter_receiver")
	}

	for _, site := range sites {
		if f.x.left <= 0 {
			break
		}

		f.x.left--
		result = f.x.combine(result, f.factoryReceiver(call, site, slot, method, values))
	}

	return result, len(sites) > 0
}

type factorySite struct {
	caller *script
	node   *jsNode
}

func (f *frame) indexFactories() {
	g := f.x.graph
	index := map[*jsNode][]factorySite{}

	f.x.left -= len(g.addresses)
	if f.x.left <= 0 {
		return
	}

	for _, path := range slices.Sorted(maps.Keys(g.addresses)) {
		caller := g.modules[g.addresses[path]]
		if caller == nil {
			continue
		}

		for _, site := range caller.calls {
			if f.x.left <= 0 {
				return
			}

			f.x.left--

			fn := site.Child("function")
			if fn == nil || fn.Kind != "identifier" {
				continue
			}

			if owner := caller.owner(fn); owner != nil && len(owner.changed[caller.text(fn)]) == 0 {
				if decl := owner.values[caller.text(fn)]; decl != nil && decl.Kind == "function_declaration" {
					index[decl] = append(index[decl], factorySite{caller, site})
					continue
				}
			}

			module, name := caller.importedSymbol(fn)
			if !strings.HasPrefix(module, ".") {
				continue
			}

			target, decl := g.target(caller, module, name)
			if target != nil && decl != nil && decl.Kind == "function_declaration" {
				index[decl] = append(index[decl], factorySite{caller, site})
			}
		}
	}

	g.factories = index
}

func (s *script) capturedParameter(n *jsNode) (*jsNode, int) {
	sc := s.owner(n)
	if sc == nil || sc.boundary == s.root || sc.boundary == s.scopes[n].boundary {
		return nil, -1
	}

	name := s.text(n)

	for i, p := range jsArgs(sc.boundary.Child("parameters")) {
		binding, _ := parameterDefault(p)
		if binding != nil && binding.Kind == "identifier" && s.text(binding) == name {
			return sc.boundary, i
		}
	}

	return nil, -1
}
