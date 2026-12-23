package scriptsyntax

import (
	"strconv"
	"strings"
)

func Literal(s string) (string, bool) {
	if len(s) < 2 || s[0] != s[len(s)-1] || (s[0] != '\'' && s[0] != '"' && s[0] != '`') {
		return "", false
	}

	if s[0] == '`' && strings.Contains(s, "${") {
		return "", false
	}

	var out strings.Builder

	for rest := s[1 : len(s)-1]; rest != ""; {
		r, _, tail, e := strconv.UnquoteChar(rest, s[0])
		if e != nil {
			return "", false
		}

		out.WriteRune(r)

		rest = tail
	}

	return out.String(), true
}
