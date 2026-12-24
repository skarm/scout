package configuration

import "strings"

func (s *script) importedSymbol(n *jsNode) (string, string) {
	if n == nil || n.Kind != "identifier" {
		return "", ""
	}

	sc := s.owner(n)
	if sc == nil {
		return "", ""
	}

	key := s.text(n)
	if len(sc.changed[key]) != 0 {
		return "", ""
	}

	module, name, _ := strings.Cut(s.imports[sc.values[key]], "#")

	return strings.TrimPrefix(module, "node:"), name
}

func pathLibrary(module string) bool {
	return module == "path" || module == "path/posix" || module == "path/win32"
}

func (s *script) pathModule(obj *jsNode) bool {
	if obj == nil {
		return false
	}

	if obj.Kind == "member_expression" {
		key := s.text(obj.Child("property"))
		if key != "win32" && key != "posix" {
			return false
		}

		obj = obj.Child("object")
		if s.overridden(obj, key) {
			return false
		}
	}

	module, name := s.importedSymbol(obj)

	return pathLibrary(module) && (name == "default" || name == "posix" || name == "win32")
}

func (s *script) pathResult(fn *jsNode) string {
	if fn == nil || s.sharedMutations().path {
		return ""
	}

	module, method := s.importedSymbol(fn)
	if obj := fn.Child("object"); obj != nil {
		if !s.pathModule(obj) {
			return ""
		}

		method = s.text(fn.Child("property"))
		if s.overridden(obj, method) {
			return ""
		}
	} else if !pathLibrary(module) {
		return ""
	}

	switch method {
	case "normalize", "resolve", "join", "dirname", "relative", "extname", "basename":
		return "string"
	}

	return ""
}

func (s *script) pathParse(call *jsNode) bool {
	fn := call.Child("function")
	if fn == nil || s.sharedMutations().path {
		return false
	}

	if obj := fn.Child("object"); obj != nil {
		return s.pathModule(obj) && s.text(fn.Child("property")) == "parse" && !s.overridden(obj, "parse")
	}

	mod, name := s.importedSymbol(fn)

	return pathLibrary(mod) && name == "parse" && !s.overridden(fn, name)
}
