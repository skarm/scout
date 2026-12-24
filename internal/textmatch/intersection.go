package textmatch

import "strings"

// GlobIntersection intersects path components and their individual wildcards.
// The second result is false for unsupported syntax or exhausted work.
func GlobIntersection(a, b string, left *int) (bool, bool) {
	if strings.ContainsAny(a+b, "[]") || !SimpleGlob(a) || !SimpleGlob(b) {
		return false, false
	}

	x, y := strings.Split(a, "/"), strings.Split(b, "/")

	return intersect(len(x), len(y), func(i int) bool { return x[i] == "**" }, func(j int) bool { return y[j] == "**" }, func(i, j int) (bool, bool) {
		if x[i] == "**" || y[j] == "**" {
			return true, true
		}

		u, v := []rune(x[i]), []rune(y[j])

		return intersect(len(u), len(v), func(i int) bool { return u[i] == '*' }, func(j int) bool { return v[j] == '*' }, func(i, j int) (bool, bool) {
			return u[i] == v[j] || u[i] == '*' || v[j] == '*' || u[i] == '?' || v[j] == '?', true
		}, func(i, j int) bool { return u[i] == '.' || v[j] == '.' }, left)
	}, nil, left)
}

type pair struct {
	i, j int
	// 0 empty, 1 or 2 dots only, 3 valid component or path.
	consumed int
}

func intersect(m, n int, starX, starY func(int) bool, compatible func(int, int) (bool, bool), dot func(int, int) bool, left *int) (bool, bool) {
	queue := []pair{{}}
	seen := map[pair]bool{}

	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]

		if seen[s] {
			continue
		}

		seen[s] = true

		*left--
		if *left <= 0 {
			return false, false
		}

		i, j := s.i, s.j
		if i == m && j == n && s.consumed == 3 {
			return true, true
		}

		x, y := i < m && starX(i), j < n && starY(j)
		if x {
			queue = append(queue, pair{i + 1, j, s.consumed})
		}

		if y {
			queue = append(queue, pair{i, j + 1, s.consumed})
		}

		if i == m || j == n {
			continue
		}

		ok, known := compatible(i, j)
		if !known {
			return false, false
		}

		if !ok {
			continue
		}

		consumed := 3
		if dot != nil && dot(i, j) {
			consumed = min(3, s.consumed+1)
		}

		if !x {
			i++
		}

		if !y {
			j++
		}

		queue = append(queue, pair{i, j, consumed})
	}

	return false, true
}

// GlobList accepts comma lists and flat brace alternatives, with bounded expansion.
func GlobList(raw string) ([]string, bool) {
	if len(raw) > 2048 {
		return nil, false
	}

	var out []string

	valid := true
	start, open := 0, false

	for i, r := range raw + "," {
		switch r {
		case '{':
			if open {
				return nil, false
			}

			open = true
		case '}':
			if !open {
				return nil, false
			}

			open = false
		case ',':
			if open {
				continue
			}

			var ok bool

			next, ok := expand(out, strings.TrimSpace(raw[start:i]))
			if !ok {
				valid = false
			} else {
				out = next
			}

			start = i + 1
		}
	}

	return out, !open && valid
}

func expand(out []string, raw string) ([]string, bool) {
	patterns := []string{raw}
	for len(patterns) > 0 {
		p := patterns[0]
		patterns = patterns[1:]

		prefix, rest, found := strings.Cut(p, "{")
		if !found {
			if strings.ContainsAny(p, "[]") || !SimpleGlob(p) {
				return nil, false
			}

			out = append(out, p)
			if len(out) > 128 {
				return nil, false
			}

			continue
		}

		group, suffix, _ := strings.Cut(rest, "}")
		if !strings.Contains(group, ",") {
			return nil, false
		}

		for option := range strings.SplitSeq(group, ",") {
			if option == "" || len(patterns) >= 128 {
				return nil, false
			}

			patterns = append(patterns, prefix+option+suffix)
		}
	}

	return out, true
}
