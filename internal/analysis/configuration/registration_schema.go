package configuration

import (
	"strings"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

func (s *script) schema(node *jsNode, out *[]report.SchemaField, input bool, depth int) {
	if node == nil {
		return
	}

	if depth > 32 || !s.step() {
		s.gap(node, "schema_limit")
		return
	}

	n := s.resolve(node)
	if n == nil {
		s.gap(node, "schema_binding")
		return
	}

	switch n.Kind {
	case "member_expression":
		if s.text(n.Child("property")) == "shape" {
			s.schema(n.Child("object"), out, input, depth+1)
			return
		}
	case "call_expression":
		if s.schemaCall(n, out, input, depth) {
			return
		}
	case scriptsyntax.KindObject:
		if s.jsonShape(n) {
			root := s.schemaJSON(n, depth)
			if err := inspectSchemaReferences(s.ctx, root, func(at source.Span) { s.hit(ruleMC004, s.ref(&jsNode{Start: at.Start, End: at.End})) }); err != nil {
				s.gap(n, "schema_reference")
			}

			s.jsonFields(root, out, input, depth)

			return
		}

		for _, p := range jsArgs(n) {
			if !s.step() {
				return
			}

			if p.Kind != "pair" {
				s.gap(p, "schema_member")
				continue
			}

			s.field(p.Child("key"), out, input)
			s.schema(p.Child("value"), out, input, depth+1)
		}

		return
	}

	s.gap(n, "schema_expression")
}

func (s *script) field(n *jsNode, out *[]report.SchemaField, input bool) {
	name := s.key(n)
	if name == "" || len(name) > 128 || n.Kind == "computed_property_name" {
		if n != nil {
			s.gap(n, "field_name")
		}

		return
	}

	ref := s.ref(n)

	*out = append(*out, report.SchemaField{NameSHA256: identifierHash(name), Location: ref})
	if input && highlySensitiveParameter(name) {
		s.hit(ruleMC003, ref)
	}
}

func (s *script) schemaCall(n *jsNode, out *[]report.SchemaField, input bool, depth int) bool {
	f := s.resolve(n.Child("function"))
	if f == nil {
		return false
	}

	arg := firstJS(n.Child("arguments"))
	if f.Kind == "function_declaration" {
		return s.schemaFactory(f, arg, out, input, depth)
	}

	obj := f.Child("object")
	method := s.text(f.Child("property"))

	if obj == nil {
		return false
	}

	if obj.Kind == "call_expression" || obj.Kind == "identifier" && s.resolve(obj) != nil && s.resolve(obj).Kind == "call_expression" {
		switch method {
		case "extend", "merge":
			s.schema(obj, out, input, depth+1)
			s.schema(arg, out, input, depth+1)

			return true
		case "describe", "optional", "default", "nullable", "meta", "min", "max", "int", "positive", "nonnegative", "finite", "strict", "array", "readonly", "refine", "transform", "trim", "url", "uuid", "email", "regex", "length", "nonempty", "nullish", "passthrough":
			s.schema(obj, out, input, depth+1)
			return true
		}
	}

	if s.text(obj.Child("property")) == "coerce" {
		obj = obj.Child("object")
	}

	if !s.zod(obj) {
		return false
	}

	switch method {
	case "object", "array", "strictObject", "looseObject", "optional", "nullable":
		if arg == nil {
			return false
		}

		s.schema(arg, out, input, depth+1)
	case "union", "tuple":
		if arg == nil || arg.Kind != scriptsyntax.KindArray {
			return false
		}

		for _, c := range jsArgs(arg) {
			s.schema(c, out, input, depth+1)
		}
	case "string", "number", "boolean", "literal", "enum", "date", "bigint", "null", "undefined":
	default:
		return false
	}

	return true
}

func (s *script) zod(n *jsNode) bool {
	v := s.imports[s.resolve(n)]
	return v == "zod#z" || strings.HasPrefix(v, "zod/v") && strings.HasSuffix(v, "#z")
}

func (s *script) wrapsShape(n *jsNode, param string) bool {
	f := n.Child("function")
	if s.text(f.Child("property")) == "meta" {
		n = f.Child("object")
		f = n.Child("function")
	}

	return param != "" && s.zod(f.Child("object")) && s.text(f.Child("property")) == "object" && s.text(firstJS(n.Child("arguments"))) == param
}

func (s *script) schemaJSON(node *jsNode, depth int) *jsonconfig.Node {
	n := s.resolve(node)
	if n == nil || depth > 32 || !s.step() {
		if node != nil {
			s.gap(node, "json_schema")
		}

		return nil
	}

	v := &jsonconfig.Node{Kind: n.Kind, Span: source.Span{Start: n.Start, End: n.End}}
	switch n.Kind {
	case scriptsyntax.KindString:
		v.String = s.key(n)
	case scriptsyntax.KindObject:
		for _, p := range jsArgs(n) {
			if !s.step() {
				break
			}

			key := p.Child("key")
			if key == nil {
				s.gap(p, "json_member")
				continue
			}

			v.Members = append(v.Members, jsonconfig.Member{Key: s.key(key), KeySpan: source.Span{Start: key.Start, End: key.End}, Value: s.schemaJSON(p.Child("value"), depth+1)})
		}
	case scriptsyntax.KindArray:
		for _, c := range jsArgs(n) {
			if !s.step() {
				break
			}

			v.Elements = append(v.Elements, s.schemaJSON(c, depth+1))
		}
	case "true", "false":
		v.Kind = jsonconfig.KindBool
		v.Bool = n.Kind == "true"
	case scriptsyntax.KindNull, scriptsyntax.KindNumber:
	default:
		s.gap(n, "json_value")
	}

	return v
}

func (s *script) jsonFields(n *jsonconfig.Node, out *[]report.SchemaField, input bool, depth int) {
	if n == nil || depth > 32 || !s.step() {
		return
	}

	if props := n.Get("properties"); props != nil {
		for _, m := range props.Members {
			ref := s.ref(&jsNode{Start: m.KeySpan.Start, End: m.KeySpan.End})

			*out = append(*out, report.SchemaField{NameSHA256: identifierHash(m.Key), Location: ref})
			if input && highlySensitiveParameter(m.Key) {
				s.hit(ruleMC003, ref)
			}

			s.jsonFields(m.Value, out, input, depth+1)
		}
	}

	s.jsonFields(n.Get("items"), out, input, depth+1)

	for _, k := range []string{"oneOf", "allOf", "anyOf", "prefixItems"} {
		if list := n.Get(k); list != nil {
			for _, item := range list.Elements {
				s.jsonFields(item, out, input, depth+1)
			}
		}
	}
}

func (s *script) jsonShape(n *jsNode) bool {
	for _, k := range []string{"properties", "type", "$ref", "$dynamicRef", "oneOf", "allOf", "anyOf", "items"} {
		if val := s.resolve(s.prop(n, k)); val != nil && (val.Kind == scriptsyntax.KindString || val.Kind == scriptsyntax.KindObject || val.Kind == scriptsyntax.KindArray) {
			return true
		}
	}

	return false
}

func (s *script) schemaFactory(f, arg *jsNode, out *[]report.SchemaField, input bool, depth int) bool {
	param := firstJS(f.Child("parameters"))

	body := firstJS(f.Child("body"))
	if param == nil || body == nil || body.Kind != "return_statement" {
		return false
	}

	for _, c := range body.Children {
		if c.Kind == "call_expression" {
			if s.wrapsShape(c, s.text(param.Child("pattern"))) {
				s.schema(arg, out, input, depth+1)
			} else {
				s.schema(c, out, input, depth+1)
			}

			return true
		}
	}

	return false
}
