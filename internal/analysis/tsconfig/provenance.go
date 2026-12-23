package tsconfig

import "github.com/skarm/scout/report"

// Walk the actual inheritance graph once per reported candidate. The edge
// budget applies to repeated parents as well as distinct config files.
func (x *Index) projectInputs(root, pkg, source location) *report.ProjectInputs {
	out := &report.ProjectInputs{ManifestSHA256: x.digests[pkg], SourceSHA256: x.digests[source]}
	seen := map[location]bool{}
	remaining := 128

	var collect func(location)

	collect = func(l location) {
		if seen[l] {
			return
		}

		seen[l] = true

		node := report.ConfigInput{Path: x.files[l], SHA256: x.digests[l], Unresolved: x.incomplete[l]}
		for _, parent := range x.inherits[l] {
			if remaining == 0 {
				if !out.Unresolved {
					x.gap(root, x.roots[root], "config_input_limit")
				}

				node.Unresolved = true

				break
			}

			remaining--

			node.Extends = append(node.Extends, x.files[parent])
			collect(parent)
		}

		out.Unresolved = out.Unresolved || node.Unresolved
		out.Inputs = append(out.Inputs, node)
	}
	collect(root)

	return out
}
