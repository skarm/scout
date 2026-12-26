package dependencies

import (
	"strconv"
	"strings"

	"golang.org/x/mod/semver"
)

func npmSelector(spec string) string {
	spec = strings.TrimPrefix(spec, "workspace:")
	if strings.HasPrefix(spec, "npm:") {
		if i := strings.LastIndexByte(spec, '@'); i > 4 {
			return spec[i+1:]
		}
	}

	return spec
}

func npmRange(spec, version string) (bool, bool) {
	if len(spec) > 1024 || !exactNPM(version) {
		return false, false
	}

	matched := false

	for part := range strings.SplitSeq(spec, "||") {
		terms := strings.Fields(part)
		if len(terms) == 3 && terms[1] == "-" {
			terms = []string{">=" + terms[0], "<=" + terms[2]}
		}

		valid, allowPre := true, semver.Prerelease("v"+version) == ""

		for i := 0; i < len(terms); i++ {
			term := terms[i]
			if strings.Trim(term, "~^=<>") == "" && i+1 < len(terms) {
				i++
				term += terms[i]
			}

			ok, pre, known := npmTerm(term, version)
			if !known {
				return false, false
			}

			valid = valid && ok
			allowPre = allowPre || pre
		}

		matched = matched || valid && allowPre
	}

	return matched, true
}

func npmTerm(term, v string) (bool, bool, bool) {
	raw := strings.TrimLeft(term, "~^=<>")
	op := strings.TrimSuffix(term, raw)
	raw = strings.TrimPrefix(raw, "v")

	base, width, ok := partial(raw)
	if !ok {
		return false, false, false
	}

	if width == 0 {
		return op != ">" && op != "<", false, op == "" || op == "=" || op == "^" || op == "~"
	}

	cmp := semver.Compare("v"+v, "v"+base)
	samePre := semver.Prerelease("v"+base) != "" && strings.SplitN(base, "-", 2)[0] == strings.SplitN(v, "-", 2)[0]
	same := func(n int) bool {
		return strings.Join(strings.SplitN(base, ".", 3)[:n], ".") == strings.Join(strings.SplitN(v, ".", 3)[:n], ".")
	}

	equal := cmp == 0
	if width < 3 {
		equal = cmp >= 0 && same(width)
	}

	switch op {
	case "", "=":
		return equal, samePre, true
	case ">=":
		return cmp >= 0, samePre, true
	case ">":
		if width < 3 {
			// A strict partial comparison starts at the next stable release.
			parts := strings.Split(base, ".")
			n, _ := strconv.ParseUint(parts[width-1], 10, 53)
			parts[width-1] = strconv.FormatUint(n+1, 10)

			return semver.Compare("v"+v, "v"+strings.Join(parts, ".")) >= 0, false, true
		}

		return cmp > 0, samePre, true
	case "<=":
		return cmp < 0 || equal, samePre, true
	case "<":
		if width < 3 {
			cmp = semver.Compare("v"+v, "v"+base+"-0")
		}

		return cmp < 0, samePre, true
	case "~", "~>":
		return cmp >= 0 && same(min(2, width)), samePre, true
	case "^":
		if width == 1 || !strings.HasPrefix(base, "0.") {
			return cmp >= 0 && same(1), samePre, true
		}

		if width == 2 || !strings.HasPrefix(base, "0.0.") {
			return cmp >= 0 && same(2), samePre, true
		}

		return cmp >= 0 && strings.SplitN(strings.SplitN(v, "-", 2)[0], "+", 2)[0] == strings.SplitN(strings.SplitN(base, "-", 2)[0], "+", 2)[0], samePre, true
	}

	return false, false, false
}

func partial(v string) (string, int, bool) {
	if exactNPM(v) {
		return v, 3, true
	}

	parts := strings.Split(v, ".")
	if len(parts) > 3 {
		return "", 0, false
	}

	nums := []string{"0", "0", "0"}
	width := 0

	for i, p := range parts {
		if p == "*" || p == "x" || p == "X" {
			continue
		}

		if _, err := strconv.ParseUint(p, 10, 53); err != nil || i != width || len(p) > 1 && p[0] == '0' {
			return "", 0, false
		}

		nums[i] = p
		width++
	}

	return strings.Join(nums, "."), width, true
}
