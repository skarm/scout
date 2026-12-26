package scriptsyntax

import (
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Literal decodes ECMAScript string literals and substitution-free templates.
// Legacy octal escapes and isolated UTF-16 surrogates are left unresolved.
func Literal(s string) (string, bool) {
	if len(s) < 2 || s[0] != s[len(s)-1] || (s[0] != '\'' && s[0] != '"' && s[0] != '`') {
		return "", false
	}

	quote := s[0]

	var out strings.Builder

	for body := s[1 : len(s)-1]; body != ""; {
		if body[0] == quote || quote == '`' && strings.HasPrefix(body, "${") {
			return "", false
		}

		r, n := utf8.DecodeRuneInString(body)
		if r == utf8.RuneError && n == 1 {
			return "", false
		}

		body = body[n:]

		switch r {
		case '\\':
			decoded, rest, ok := literalEscape(body)
			if !ok {
				return "", false
			}

			body = rest

			if decoded < 0 {
				continue
			}

			r = decoded
		case '\r', '\n':
			if quote != '`' {
				return "", false
			}

			if r == '\r' {
				body = strings.TrimPrefix(body, "\n")
				r = '\n'
			}
		}

		out.WriteRune(r)
	}

	return out.String(), true
}

func literalEscape(body string) (rune, string, bool) {
	r, n := utf8.DecodeRuneInString(body)
	if r == utf8.RuneError && n <= 1 {
		return 0, "", false
	}

	rest := body[n:]

	switch r {
	case '\r':
		return -1, strings.TrimPrefix(rest, "\n"), true
	case '\n', '\u2028', '\u2029':
		return -1, rest, true
	case '0':
		return 0, rest, len(rest) == 0 || rest[0] < '0' || rest[0] > '9'
	case '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return 0, "", false
	case 'b':
		r = '\b'
	case 'f':
		r = '\f'
	case 'n':
		r = '\n'
	case 'r':
		r = '\r'
	case 't':
		r = '\t'
	case 'v':
		r = '\v'
	case 'x':
		return literalHex(rest, 2)
	case 'u':
		if strings.HasPrefix(rest, "{") {
			end := strings.IndexByte(rest, '}')
			if end < 2 {
				return 0, "", false
			}

			value, _, ok := literalHex(rest[1:], end-1)

			return value, rest[end+1:], ok && utf8.ValidRune(value)
		}

		value, tail, ok := literalHex(rest, 4)
		if !ok || !utf16.IsSurrogate(value) {
			return value, tail, ok
		}

		if !strings.HasPrefix(tail, `\u`) {
			return 0, "", false
		}

		low, tail, ok := literalHex(tail[2:], 4)
		value = utf16.DecodeRune(value, low)

		return value, tail, ok && value != utf8.RuneError
	}
	// A non-escape character evaluates to the character itself.
	return r, rest, true
}

func literalHex(s string, n int) (rune, string, bool) {
	if len(s) < n {
		return 0, "", false
	}

	v, err := strconv.ParseUint(s[:n], 16, 21)

	return rune(v), s[n:], err == nil
}
