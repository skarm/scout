package textmatch

import (
	"path"
	"strings"
)

func SimpleGlob(p string) bool {
	if p == "" || strings.ContainsAny(p, "!{}\\") || path.IsAbs(p) {
		return false
	}

	for _, part := range strings.Split(p, "/") {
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

	for _, p := range strings.Split(pattern, "/") {
		if p == "**" {
			for j := range parts {
				prev[j+1] = prev[j+1] || prev[j]
			}

			continue
		}

		for j := len(parts) - 1; j >= 0; j-- {
			ok, _ := path.Match(p, parts[j])
			prev[j+1] = prev[j] && ok
		}

		prev[0] = false
	}

	return prev[len(parts)]
}
