package shellsyntax

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Keep the result unknown. Character classes depend on the shell locale
// and the interpretation of a quoted pattern depends on its context.
func readOnlyPatternReplacement(r *syntax.Replace) bool {
	if !r.All || r.Orig == nil || len(r.Orig.Parts) != 1 {
		return false
	}

	if quoted, ok := r.Orig.Parts[0].(*syntax.SglQuoted); ok && !quoted.Dollar {
		_, literal := replacementOperand(r.With, false)
		return literal
	}

	pattern, ok := r.Orig.Parts[0].(*syntax.Lit)
	if !ok {
		return false
	}

	switch {
	case pattern.Value == `\'`, literalBracketPattern(pattern.Value):
		_, literal := replacementOperand(r.With, false)
		return literal
	default:
		// A leading % or # can have pattern semantics. Both operands
		// are still read-only when the rest is literal text.
		if !strings.HasPrefix(pattern.Value, "%") && !strings.HasPrefix(pattern.Value, "#") {
			return false
		}

		_, plain := replacementLiteral(pattern.Value, false)
		_, literal := replacementOperand(r.With, false)

		return plain && literal
	}
}

// A single literal bracket expression can match different characters under
// different locales. It cannot change bindings. Never fold its result.
func literalBracketPattern(pattern string) bool {
	if pattern == "[[:space:]]" || pattern == "[[:cntrl:]]" {
		return true
	}

	if len(pattern) < 3 || pattern[0] != '[' || pattern[len(pattern)-1] != ']' {
		return false
	}

	return !strings.ContainsAny(pattern[1:len(pattern)-1], "[]$\x60")
}

func literalReplacement(n *syntax.ParamExp, raw string) *LiteralReplacement {
	r := n.Repl
	if r == nil || !r.All || !shellIdentifier(n.Param.Value) || !strings.HasPrefix(raw, "${"+n.Param.Value+"//") {
		return nil
	}

	return literalReplacementOperands(r)
}

func literalReplacementOperands(r *syntax.Replace) *LiteralReplacement {
	pattern, ok := replacementOperand(r.Orig, true)
	if !ok || pattern == "" {
		return nil
	}

	value, ok := replacementOperand(r.With, false)
	if !ok {
		return nil
	}

	return &LiteralReplacement{Pattern: pattern, Value: value}
}

func replacementOperand(word *syntax.Word, pattern bool) (string, bool) {
	if word == nil {
		return "", true
	}

	if len(word.Parts) != 1 {
		return "", false
	}

	switch part := word.Parts[0].(type) {
	case *syntax.Lit:
		return replacementLiteral(part.Value, pattern)
	case *syntax.SglQuoted:
		if pattern && part.Dollar && len(part.Value) == 2 && part.Value[0] == '\\' {
			switch part.Value[1] {
			case 'n':
				return "\n", true
			case 'r':
				return "\r", true
			case 't':
				return "\t", true
			}
		}
	}

	return "", false
}

func replacementLiteral(raw string, pattern bool) (string, bool) {
	var value strings.Builder

	for i := 0; i < len(raw); i++ {
		b := raw[i]
		switch {
		case b == '\\':
			// Bash versions differ on other backslash escapes here.
			i++
			if i == len(raw) || raw[i] != '\\' && raw[i] != '"' && raw[i] != '/' {
				return "", false
			}

			b = raw[i]
		case b < ' ' || b > '~' || strings.ContainsRune("$&~\x60\"'", rune(b)):
			return "", false
		case pattern && strings.ContainsRune("*?[]()|@!+/#%", rune(b)):
			return "", false
		}

		value.WriteByte(b)
	}

	return value.String(), true
}
