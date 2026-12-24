package configuration

import (
	"strings"

	"github.com/skarm/scout/internal/syntax/scriptsyntax"
)

func (s *script) nodeResult(n *jsNode) string {
	switch n.Kind {
	case "new_expression":
		if s.nodeExport(n.Child("constructor"), "string_decoder", "StringDecoder") {
			return "decoder"
		}
	case "await_expression":
		for _, c := range n.Children {
			if c.Kind != "await" && c.Kind != "comment" {
				return s.agreeNodeType(c, s.awaitedResult)
			}
		}
	case "call_expression":
		fn := n.Child("function")
		obj := fn.Child("object")

		method := s.text(fn.Child("property"))
		switch method {
		case "from", "concat", "alloc", "allocUnsafe", "allocUnsafeSlow":
			if s.nodeBuffer(obj) && !s.overridden(obj, method) {
				return "buffer"
			}
		}

		return s.fileReadType(n, false)
	}

	return ""
}

func (s *script) awaitedResult(call *jsNode) string {
	if call.Kind != "call_expression" {
		return ""
	}

	fn := call.Child("function")
	switch method := s.text(fn.Child("property")); method {
	case "all", "allSettled":
		obj := fn.Child("object")
		if s.builtinGlobal(obj) != "Promise" || s.overridden(obj, method) || s.overridden(obj, "resolve") {
			return ""
		}

		// A modified array prototype can turn the aggregate into a thenable.
		if s.changedProperty(mutationIdentity{symbol: "prototype:array"}, "then") || s.changedProperty(mutationIdentity{symbol: "prototype:object"}, "then") || s.mutations["then"] {
			return ""
		}

		return "array"
	}

	if t := s.fileReadType(call, true); t != "" {
		return t
	}

	return s.asyncReturn(call)
}

func (s *script) nodeBuffer(obj *jsNode) bool {
	if obj == nil {
		return false
	}

	if obj.Kind == "identifier" && s.text(obj) == "Buffer" && s.scopes[obj] != nil && s.owner(obj) == nil {
		s.indexMutations()
		return !s.mutations["global:Buffer"] && !s.mutations["global:*"]
	}

	return s.nodeExport(obj, "buffer", "Buffer")
}

func (s *script) nodeExport(n *jsNode, module, name string) bool {
	if n == nil {
		return false
	}

	m, k := s.importedSymbol(n)
	if n.Kind == "member_expression" {
		obj := n.Child("object")
		m, k = s.importedSymbol(obj)

		return m == module && k == "default" && s.text(n.Child("property")) == name && !s.overridden(obj, name)
	}

	return m == module && k == name && !s.overridden(n, name)
}

// Only the promise API has an awaitable read result. The callback variant
// delivers its bytes separately and must not type the call expression.
func (s *script) fileReadType(call *jsNode, awaited bool) string {
	if call.Kind != "call_expression" {
		return ""
	}

	module, name := s.readBinding(call.Child("function"))
	switch {
	case module == "fs/promises" && name == "realpath" && awaited || module == "fs" && name == "realpathSync":
		args := jsArgs(call.Child("arguments"))
		if len(args) == 1 && args[0].Kind != "spread_element" {
			return "string"
		}

		return ""
	case module == "fs/promises" && name == "readdir" && !awaited:
		return "promise"
	case name == "readdir" || name == "readdirSync":
		return s.directoryResult(call, awaited)
	case module == "fs/promises" && name == "readFile":
		if !awaited {
			return "promise"
		}
	case module == "fs" && name == "readFileSync":
	default:
		return ""
	}

	args := jsArgs(call.Child("arguments"))
	if len(args) == 0 || len(args) > 2 || args[0].Kind == "spread_element" {
		return ""
	}

	if len(args) == 1 {
		return "buffer"
	}

	return s.agreeNodeType(args[1], s.readOption)
}

func (s *script) readBinding(fn *jsNode) (string, string) {
	if fn == nil {
		return "", ""
	}

	module, name := s.importedSymbol(fn)

	receiver := fn.Child("object")
	if receiver != nil {
		name = s.text(fn.Child("property"))
		if name != "statSync" && name != "lstatSync" && name != "fstatSync" && name != "readFile" && name != "readFileSync" && name != "readdir" && name != "readdirSync" && name != "realpath" && name != "realpathSync" {
			return "", ""
		}

		m, member := s.importedSymbol(receiver)
		switch {
		case member == "default":
			module = m
		case s.nodeExport(receiver, "fs", "promises") && !s.changedProperty(mutationIdentity{symbol: "module:fs"}, "promises"):
			module = "fs/promises"
		default:
			return "", ""
		}
	} else {
		receiver = fn
	}

	if module == "" || s.overridden(receiver, name) {
		return "", ""
	}

	return module, name
}

func (s *script) agreeNodeType(n *jsNode, infer func(*jsNode) string) string {
	opts := s.choices(n)
	if opts.unknown {
		return ""
	}

	kind := ""

	for _, v := range opts.nodes {
		t := infer(v)
		if t == "" || kind != "" && t != kind {
			return ""
		}

		kind = t
	}

	return kind
}

func (s *script) readOption(option *jsNode) string {
	if option.Kind != "object" {
		return s.encodingType(option)
	}

	fields, ok := s.readOptions(option)
	if !ok || s.overridden(option, "encoding") {
		return ""
	}

	encoding := fields["encoding"]
	if encoding == nil {
		return "buffer"
	}

	return s.agreeNodeType(encoding, s.encodingType)
}

func (s *script) encodingType(n *jsNode) string {
	if n.Kind == "null" {
		return "buffer"
	}

	if n.Kind != "template_string" && n.Kind != "string" {
		return ""
	}

	encoding, ok := scriptsyntax.Literal(s.text(n))
	if !ok {
		return ""
	}

	switch strings.ToLower(encoding) {
	case "utf8", "utf-8", "utf16le", "utf-16le", "ucs2", "ucs-2", "ascii", "latin1", "binary", "hex", "base64", "base64url":
		return "string"
	}

	return ""
}
