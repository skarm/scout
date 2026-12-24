package bundle

import "strings"

// The frontend keeps interpolation expressions, but not the intervening
// literal pieces. Stop before any escape whose decoded bytes are unknown.
func pythonTemplatePrefix(raw string) string {
	i := strings.IndexAny(raw, "'\"")
	if i < 1 || i > 2 {
		return ""
	}

	kind := strings.ToLower(raw[:i])
	if kind != "f" && kind != "fr" && kind != "rf" {
		return ""
	}

	quote := raw[i : i+1]
	if strings.HasPrefix(raw[i:], strings.Repeat(quote, 3)) {
		quote = strings.Repeat(quote, 3)
	}

	body := raw[i+len(quote):]
	if len(body) > maxBundleConcatBytes {
		body = body[:maxBundleConcatBytes]
	}

	var result strings.Builder

	for len(body) > 0 {
		if strings.HasPrefix(body, quote) || body[0] == '\\' && kind == "f" || body[0] == '\r' {
			break
		}

		if body[0] == '{' || body[0] == '}' {
			if len(body) < 2 || body[1] != body[0] {
				break
			}

			body = body[1:]
		}

		result.WriteByte(body[0])
		body = body[1:]
	}

	return result.String()
}

func (b *bundleAnalysis) pythonJoin(callee bundleValue, names []string, args []bundleValue) bundleValue {
	if len(args) != 1 || len(names) != 1 || names[0] != "" {
		return bundleValue{}
	}

	seq := args[0].currentList()
	sep := *callee.joinSeparator

	result := mergeBundleValue(bundleValue{}, seq)
	if len(seq.items) > 1 || seq.items == nil {
		result = mergeBundleValue(result, callee)
	}

	if seq.optional || seq.items == nil || !b.spend(len(seq.items)) {
		return result
	}

	var text strings.Builder

	for i, item := range seq.items {
		if !item.known || item.optional {
			return result
		}

		if i != 0 {
			if len(sep) > maxBundleConcatBytes-text.Len() {
				return result
			}

			text.WriteString(sep)
		}

		if len(item.text) > maxBundleConcatBytes-text.Len() {
			return result
		}

		text.WriteString(item.text)
	}

	result.text, result.known = text.String(), true

	return result
}
