package textmatch

import (
	"path"
	"slices"
	"strings"
)

func SimpleGlob(p string) bool {
	if p == "" || strings.ContainsAny(p, "!{}\\") || path.IsAbs(p) {
		return false
	}

	for part := range strings.SplitSeq(p, "/") {
		if part == "" || part == ".." || part == "." || strings.Contains(part, "**") && part != "**" {
			return false
		}

		if _, err := path.Match(part, ""); err != nil {
			return false
		}
	}

	return true
}

func MatchGlob(pattern, name string) bool {
	parts := strings.Split(name, "/")
	prev := make([]bool, len(parts)+1)
	prev[0] = true

	for p := range strings.SplitSeq(pattern, "/") {
		if p == "**" {
			for j := range parts {
				prev[j+1] = prev[j+1] || prev[j]
			}

			continue
		}

		for j, part := range slices.Backward(parts) {
			ok, _ := path.Match(p, part)
			prev[j+1] = prev[j] && ok
		}

		prev[0] = false
	}

	return prev[len(parts)]
}
