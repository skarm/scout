package configuration

// dirents denotes Dirent objects with text names. Buffer names, ambiguous
// flags and mutable options still guarantee an array on normal completion.
func (s *script) directoryResult(call *jsNode, awaited bool) string {
	if call == nil || call.Kind != "call_expression" {
		return ""
	}

	module, name := s.readBinding(call.Child("function"))
	if !(module == "fs" && name == "readdirSync" || module == "fs/promises" && name == "readdir" && awaited) {
		return ""
	}

	if awaited && (s.mutations["then"] || s.mutations["*"] || s.changedProperty(mutationIdentity{symbol: "prototype:object"}, "then") || s.changedProperty(mutationIdentity{symbol: "prototype:array"}, "then")) {
		return ""
	}

	args := jsArgs(call.Child("arguments"))
	if len(args) == 0 || len(args) > 2 || args[0].Kind == "spread_element" {
		return ""
	}

	if len(args) == 1 {
		return "strings"
	}

	if t := s.agreeNodeType(args[1], s.directoryOption); t != "" {
		return t
	}

	return "array"
}

func (s *script) directoryOption(option *jsNode) string {
	if option.Kind != "object" {
		return s.directoryEncoding(option)
	}

	fields, ok := s.readOptions(option)
	if !ok || s.overridden(option, "encoding") || s.overridden(option, "withFileTypes") {
		return ""
	}

	if encoding := fields["encoding"]; encoding != nil && s.agreeNodeType(encoding, s.directoryEncoding) != "strings" {
		return ""
	}

	if flag := fields["withFileTypes"]; flag != nil {
		return s.agreeNodeType(flag, func(n *jsNode) string {
			switch n.Kind {
			case "true":
				return "dirents"
			case "false":
				return "strings"
			}

			return ""
		})
	}

	return "strings"
}

func (s *script) directoryEncoding(n *jsNode) string {
	if n.Kind == "null" || s.encodingType(n) == "string" {
		return "strings"
	}

	return ""
}

// Collect only data properties. Accessors, spreads, computed keys and
// duplicate definitions prevent proving which options reach the API.
func (s *script) readOptions(option *jsNode) (map[string]*jsNode, bool) {
	fields := map[string]*jsNode{}

	for _, field := range jsArgs(option) {
		if !s.step() {
			return nil, false
		}

		key, value := field, field
		if field.Kind == "pair" {
			key, value = field.Child("key"), field.Child("value")
			if key == nil || key.Kind == "computed_property_name" || value == nil {
				return nil, false
			}
		} else if field.Kind != "shorthand_property_identifier" {
			return nil, false
		}

		name := s.key(key)
		if name == "" || name == "__proto__" || fields[name] != nil {
			return nil, false
		}

		fields[name] = value
	}

	return fields, true
}
