package configuration

import "strings"

// Keep the property name with each origin when a record contains a
// descriptor. The descriptor belongs to the field, not to the record.
func (f *frame) fileRecord(n *jsNode) string {
	var (
		names, values []string
		combined      string
	)

	known := true

	for _, p := range jsArgs(n) {
		if f.x.left <= 0 {
			break
		}

		name := f.s.assignedKey(p)
		if name == "" || p.Kind != "pair" && p.Kind != "shorthand_property_identifier" {
			known = false
		}

		v := f.eval(p)

		names = append(names, name)
		values = append(values, v)
		combined = f.x.combine(combined, v)
	}

	if !f.x.handle(combined) {
		return combined
	}

	if !known {
		f.cause(n, "descriptor_projection")
		return unprojected(combined)
	}

	var result string

	for i, v := range values {
		if v == "" {
			continue
		}

		prefix := "#" + identifierHash(names[i]) + ":"

		for origin := range strings.SplitSeq(v, ",") {
			if strings.HasPrefix(origin, "#") {
				f.cause(n, "descriptor_projection")
				return unprojected(combined)
			}

			result = f.x.combine(result, prefix+origin)
		}
	}

	return result
}

func unprojected(value string) string {
	var origins []string

	for id := range strings.SplitSeq(value, ",") {
		if strings.HasPrefix(id, "#") {
			_, id, _ = strings.Cut(id, ":")
		}

		if id != "" && !strings.HasPrefix(id, "@") {
			origins = append(origins, id)
		}
	}

	return strings.Join(origins, ",")
}

func (f *frame) project(n *jsNode, value, key string) string {
	if !strings.Contains(value, "#") {
		return value
	}

	if key == "" {
		f.cause(n, "descriptor_projection")
		return unprojected(value)
	}

	prefix := "#" + identifierHash(key) + ":"

	var result string

	for id := range strings.SplitSeq(value, ",") {
		if !strings.HasPrefix(id, "#") {
			result = f.x.combine(result, id)
		} else if origin, ok := strings.CutPrefix(id, prefix); ok {
			result = f.x.combine(result, origin)
		}
	}

	return result
}
