package shell

import (
	"cmp"
	"context"
	"slices"
	"sort"
	"strings"

	"github.com/skarm/scout/internal/analysis/analysisbudget"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/internal/textmatch"
)

// Typed source envelopes stay under their selected parser, including rejected
// units. Opaque and prose fences still receive bounded heuristic observations.
// Merge exclusions once for logarithmic lookup on each physical line.
type proseExclusions []source.Span

// CandidateSpans selects bounded prose candidates without reparsing typed source units.
func CandidateSpans(ctx context.Context, d document.File) ([]source.Span, bool) {
	for _, h := range d.Classification().Languages {
		if h.Language != language.Text && h.Language != language.Markdown {
			return nil, false
		}
	}

	text := d.Artifact().Content()

	var spans []source.Span

	excluded := proseExcludedRanges(d)
	offset := 0

	for line := range strings.Lines(text) {
		if !analysisbudget.Consume(ctx, 1) {
			return spans, true
		}

		span := source.Span{Start: offset, End: offset + len(line)}

		offset = span.End
		if !excluded.covers(span) && proseShellLine(line) {
			if len(spans) >= document.MaxRegions {
				return spans, true
			}

			spans = append(spans, span)
		}
	}

	return spans, false
}

// Prose candidates use ASCII word boundaries even in Unicode text.
func proseShellLine(line string) bool {
	line = strings.TrimLeft(line, "\t ")
	if line == "" {
		return false
	}

	switch line[0] {
	case '{', '(':
		return true
	case '-', '*', '+':
		rest := strings.TrimLeft(line[1:], "\t ")
		return len(rest) < len(line)-1 && proseShellPrefix(rest, false)
	default:
		return proseShellPrefix(line, true)
	}
}

func proseShellPrefix(line string, compound bool) bool {
	if line == "" {
		return false
	}

	switch {
	case line[0] == '`', strings.HasPrefix(line, "$("), strings.HasPrefix(line, "cu\\"), strings.HasPrefix(line, "wg\\"):
		return true
	case line[0] == '\'', line[0] == '"':
		line = line[1:]
		compound = false
	}

	end := 0
	for end < len(line) && proseShellWordByte(line[end]) {
		end++
	}

	rest := line[end:]
	switch line[:end] {
	case "curl", "wget", "rm", "chmod", "git", "cp", "mv", "install", "env", "command", "sudo", "bash", "sh", "echo", "printf":
		return true
	case "r":
		if len(rest) >= 2 && (rest[0] == '\'' || rest[0] == '"') && rest[1] == 'm' &&
			(len(rest) == 2 || !proseShellWordByte(rest[2])) {
			return true
		}
	case "if", "for", "while", "until", "case", "time", "function":
		return compound
	}

	return compound && end > 0 && (line[0] < '0' || line[0] > '9') && strings.HasPrefix(rest, "()")
}

func proseShellWordByte(b byte) bool { return textmatch.Alnum(b) || b == '_' }

func proseExcludedRanges(d document.File) proseExclusions {
	var ranges []source.Span

	for _, unit := range d.Units() {
		if language.Structured(unit.Language) {
			ranges = append(ranges, unit.Span)
		}
	}

	for _, region := range d.Regions() {
		if language.Structured(region.Language) {
			ranges = append(ranges, region.Span)
		}
	}

	slices.SortFunc(ranges, func(a, b source.Span) int { return cmp.Compare(a.Start, b.Start) })

	var merged proseExclusions
	for _, at := range ranges {
		if len(merged) == 0 || merged[len(merged)-1].End < at.Start {
			merged = append(merged, at)
		} else {
			merged[len(merged)-1].End = max(merged[len(merged)-1].End, at.End)
		}
	}

	return merged
}

func (e proseExclusions) covers(at source.Span) bool {
	i := sort.Search(len(e), func(i int) bool { return e[i].End >= at.End })
	return i < len(e) && e[i].Start <= at.Start
}
