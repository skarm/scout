package configuration

import (
	"maps"
	"slices"
	"strings"
)

// A module imported solely for its side effects can still replace the
// global objects. Check each captured script once.
type intrinsicWrites struct {
	indexed, prototype, console, array, cwd, fs, path, dynamic bool
	replaced                                                   map[string]bool
	methods                                                    map[string]map[string]bool
}

func (s *script) globalUse(n, parent, outer *jsNode) {
	if s.graph == nil || parent == nil {
		return
	}

	s.moduleUse(n, parent)

	name := s.text(n)
	if (name == "globalThis" || name == "global" || name == "window" || name == "self") && s.owner(n) == nil && (parent.Kind == "member_expression" || parent.Kind == "subscript_expression") && parent.Child("object") == n {
		name = s.memberName(parent)
		n, parent = parent, outer
	}

	if parent == nil || n.Kind == "identifier" && s.owner(n) != nil {
		return
	}

	if name == "eval" {
		s.graph.globals.dynamic = true
		return
	}

	if parent.Kind == "member_expression" && parent.Child("object") == n && s.memberName(parent) != "prototype" {
		return
	}

	if parent.Kind == "new_expression" && parent.Child("constructor") == n || parent.Kind == "call_expression" && parent.Child("function") == n {
		return
	}

	switch name {
	case "String", "Number":
		if parent.Kind == "member_expression" && s.memberName(parent) == "prototype" {
			s.graph.globals.notePrototype(strings.ToLower(name), "*")
		}
	case "process":
		s.graph.globals.cwd = true
	case "console":
		s.graph.globals.console = true
	case "Array", "Object":
		s.graph.globals.prototype = true
	}
}

func (s *script) sharedMutations() intrinsicWrites {
	g := s.graph
	if g == nil {
		return intrinsicWrites{}
	}

	if !g.globals.indexed {
		g.globals.indexed = true
		for _, path := range slices.Sorted(maps.Keys(g.addresses)) {
			m := g.modules[g.addresses[path]]
			if m != nil {
				g.globals.include(m)
			}
		}
	}

	return g.globals
}

func (g *intrinsicWrites) include(s *script) {
	s.indexMutations()

	if !s.step() || s.mutations["*"] || s.mutations["global:*"] || g.dynamic {
		g.dynamic = true
		g.path = true
		g.prototype, g.console, g.array, g.cwd, g.fs = true, true, true, true, true

		return
	}

	if s.replacedBinding("Array") || s.replacedBinding("Object") || len(s.propertyWrites[mutationIdentity{symbol: "prototype:array"}]) > 0 || len(s.propertyWrites[mutationIdentity{symbol: "prototype:object"}]) > 0 || s.changedProperty(globalIdentity("Array"), "species") {
		g.prototype = true
	}

	g.includePrimitives(s)
	g.path = g.path || len(s.propertyWrites[mutationIdentity{symbol: "module:path"}]) > 0
	g.cwd = g.cwd || s.replacedBinding("process") || s.changedProperty(globalIdentity("process"), "cwd") || s.mutations["cwd"]
	g.fs = g.fs || len(s.propertyWrites[mutationIdentity{symbol: "module:fs"}]) != 0 || s.mutations["statSync"] || s.mutations["lstatSync"] || s.mutations["fstatSync"] || s.mutations["readdirSync"] || s.mutations["then"] || s.mutations["isFile"] || s.mutations["isDirectory"]
	g.console = g.console || s.replacedBinding("console") || len(s.propertyWrites[globalIdentity("console")]) != 0

	g.array = g.array || s.replacedBinding("Array") || s.changedProperty(globalIdentity("Array"), "isArray") || s.mutations["isArray"]
	for k := range s.mutations {
		g.prototype = g.prototype || standardMethod("array", k)
		g.console = g.console || standardMethod("console", k)
	}
}

func (s *script) moduleUse(n, parent *jsNode) {
	switch parent.Kind {
	case "namespace_import", "import_clause", "nested_type_identifier", "import_specifier":
		return
	}

	mod, member := s.importedSymbol(n)
	if mod == "fs" && (member == "Stats" || member == "default" && s.memberName(parent) == "Stats") {
		s.graph.globals.fs = true
	}

	if parent.Kind == "member_expression" || member != "default" {
		return
	}

	switch mod {
	case "fs":
		s.graph.globals.fs = true
	case "process":
		s.graph.globals.cwd = true
	case "path", "path/posix", "path/win32":
		s.graph.globals.path = true
	}
}

func (g *intrinsicWrites) notePrototype(kind, key string) {
	if g.methods == nil {
		g.methods = map[string]map[string]bool{}
	}

	if g.methods[kind] == nil {
		g.methods[kind] = map[string]bool{}
	}

	g.methods[kind][key] = true
}

func (g *intrinsicWrites) includePrimitives(s *script) {
	for _, name := range []string{"String", "Number", "Boolean"} {
		if s.replacedBinding(name) || len(s.propertyWrites[globalIdentity(name)]) != 0 {
			if g.replaced == nil {
				g.replaced = map[string]bool{}
			}

			g.replaced[name] = true
		}
	}

	for _, kind := range []string{"string", "number", "object"} {
		for method := range s.propertyWrites[mutationIdentity{symbol: "prototype:" + kind}] {
			g.notePrototype(kind, method)
		}
	}

	for key := range s.mutations {
		if standardMethod("string", key) || standardMethod("number", key) {
			g.notePrototype("object", key)
		}
	}
}

func (g intrinsicWrites) primitiveChanged(kind, method string) bool {
	own, obj := g.methods[kind], g.methods["object"]
	return g.dynamic || own[method] || own["*"] || obj[method] || obj["*"]
}
