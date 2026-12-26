package dependencies

import (
	"context"
	"iter"
	"strings"
	"unicode"

	"github.com/skarm/scout/internal/syntax/source"
)

// Source options affect every requirement, including preceding lines. Only
// literal public indexes retain the default declaration identity; includes and
// alternate candidate locations stay unresolved without opening anything.
func requirementsPublicSource(ctx context.Context, text string) bool {
	public := true

	for span, line := range requirementLines(text, false) {
		if ctx.Err() != nil {
			return false
		}

		// An escaped prefix can introduce an option on the following line.
		if strings.HasPrefix(line, "\\") {
			return false
		}

		if !strings.HasPrefix(line, "-") {
			continue
		}
		// Continuations and escaped option tokens require pip's lexer. Do not
		// infer a public source from a partially recognized global option line.
		if strings.Contains(text[span.Start:span.End], "\\") {
			return false
		}

		var resolved bool

		public, resolved = requirementsSourceLine(line, public)
		if !resolved {
			return false
		}
	}

	return public
}

func requirementsSourceLine(line string, public bool) (bool, bool) {
	words := strings.Fields(line)
	for i := 0; i < len(words); i++ {
		flag, value, attached := strings.Cut(words[i], "=")
		if !strings.HasPrefix(flag, "--") && len(flag) > 2 {
			flag, value, attached = flag[:2], words[i][2:], true
		}

		switch flag {
		case "--no-index", "--find-links", "-f", "--requirement", "-r", "--constraint", "-c":
			return false, false
		case "--index-url", "-i", "--extra-index-url":
			if !attached && i+1 < len(words) {
				i++
				value = words[i]
			}

			if len(value) >= 2 && (value[0] == '\'' || value[0] == '"') && value[len(value)-1] == value[0] {
				value = value[1 : len(value)-1]
			}

			known := publicPythonRegistry(value)
			if flag == "--extra-index-url" && !known {
				return false, false
			}

			if flag != "--extra-index-url" {
				public = known
			}
		}
	}

	return public, true
}

// RequirementLines strips a single leading UTF-8 BOM, comments and surrounding
// whitespace for parsing. Spans address the original bytes and include each
// physical line terminator. Keep active continuation fragments for source
// evidence, even though they are not independent declarations.
func RequirementLines(text string) iter.Seq2[source.Span, string] {
	return requirementLines(text, true)
}

func requirementLines(text string, includeFragments bool) iter.Seq2[source.Span, string] {
	return func(yield func(source.Span, string) bool) {
		body := strings.TrimPrefix(text, "\ufeff")

		var continued, inComment bool

		offset := len(text) - len(body)
		for offset < len(text) {
			end := len(text)
			if i := strings.IndexAny(text[offset:], "\r\n"); i >= 0 {
				end = offset + i + 1
				if text[end-1] == '\r' && end < len(text) && text[end] == '\n' {
					end++
				}
			}

			line := strings.TrimRight(text[offset:end], "\r\n")
			code := requirementCode(line)
			part := strings.TrimSpace(code)

			if inComment || (continued && !includeFragments) {
				part = ""
			}

			if !yield(source.Span{Start: offset, End: end}, part) {
				return
			}

			// pip joins before stripping comments, except on full-line comments.
			continued = strings.HasSuffix(line, "\\") && !strings.HasPrefix(strings.TrimSpace(line), "#")
			inComment = continued && (inComment || len(code) < len(line))
			offset = end
		}
	}
}

// A leading or whitespace-separated '#' starts a comment. A URL fragment remains data.
func requirementCode(line string) string {
	space := true
	for i, r := range line {
		if r == '#' && space {
			return line[:i]
		}

		space = unicode.IsSpace(r)
	}

	return line
}
