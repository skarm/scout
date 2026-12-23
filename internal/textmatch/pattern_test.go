package textmatch_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/textmatch"
)

func TestPatternFilterRejectsUnrelatedFragments(t *testing.T) {
	for _, tc := range []struct{ expression, text string }{
		{`(?i)(?:draft|send)\s+message`, "the message to send now"},
		{`(?i)(?:send\s+message|display\s+status)`, "send status"},
		{`(?i)(?:read|write)\s+(?:data|files)`, "readOnly = files"},
		{`(?i)save\s+state`, "save applicationState"},
		{`(?i)(?:load\s+config|загрузить\s+настройки)`, "loadConfig — настройки"},
	} {
		folded, ascii := textmatch.FoldPattern(tc.text)
		if textmatch.NewPatternFilter(tc.expression).Allows(folded, ascii) {
			t.Errorf("unnecessary full scan for %q on %q", tc.expression, tc.text)
		}
	}
}

func TestPatternFilterKeepsPossibleMatches(t *testing.T) {
	for _, tc := range []struct{ expression, text string }{
		{`(?i)word\s+suffix`, strings.Repeat("wording ", 1000) + "word suffix"},
		{`(?i)(?:foobar|foo)\s*bar`, "foobar"},
		{`(?i)(?:read|write)\s+(?:data|files)`, "readOnly read\tFILES"},
		{`(?i)\s+(?:foo)+\s+`, " foofoo "},
		{`(?i)\s+(?:ab){2,3}\s+`, " ababab "},
		{`(?i)(?:a\s+|x)?word`, "word"},
		{`(?i)\s+aba\s+`, "ababa aba "},
		{`(?i)(?:later|early)\s+report`, "early report later"},
		{`(?i)aba\s+`, "ababa "},
		{`(?i)(foo|\d+)\s+bar`, "42 BAR"},
		{`(?i)(?:key|value)\s+system`, "Key\nſystem"},
		{`(?i)\s+�\s+`, " \xff "},
		{`(?i)\s+(foo|бар)\s+`, " БАР\t"},
	} {
		folded, ascii := textmatch.FoldPattern(tc.text)
		if !regexp.MustCompile(tc.expression).MatchString(tc.text) || !textmatch.NewPatternFilter(tc.expression).Allows(folded, ascii) {
			t.Errorf("lost %q on %q", tc.expression, tc.text)
		}
	}
}

func TestIndexedSearchPreservesMatches(t *testing.T) {
	padding := strings.Repeat("ordinary text. ", 800)
	for _, tc := range []struct{ expr, text string }{
		{`(?i)\b(?:send|show|start)\s+message`, "éSEND message"},
		{`(?im)^((?:upload|copy)\s+)?report$`, "\nreport"},
		{`(?i)\B(?:abc|def)\b`, "xabc"},
		{`(?i)(?:[显顯]示|print)\s+data`, "显示 data"},
		{`(?i)(?:keep|save)\s+state`, "Keep ſtate"},
		{`(?i)aba\s+test`, "ababa test"},
		{`foo\s+bar`, strings.Repeat("food ", 600) + "foo bar"},
		{`(?i)\b(?:foo|fox)\s+bar`, "\xfffoo bar"},
	} {
		text := padding + tc.text
		folded, ascii := textmatch.FoldPattern(text)
		if !regexp.MustCompile(tc.expr).MatchString(text) || !textmatch.NewPatternFilter(tc.expr).AllowsMatch(t.Context(), text, folded, ascii, textmatch.IndexGrams(folded)) {
			t.Errorf("lost %q", tc.expr)
		}
	}
	text := "send a " + padding + " message"
	folded, ascii := textmatch.FoldPattern(text)
	if textmatch.NewPatternFilter(`(?i)\b(?:send|show)\s+message`).AllowsMatch(t.Context(), text, folded, ascii, textmatch.IndexGrams(folded)) {
		t.Fatal("distant words should not require a full scan")
	}
}

func FuzzIndexedPatternFilter(f *testing.F) {
	f.Add("(?i)\\b(?:send|show)\\s+message", "SEND message")
	f.Add("(?i)(?:ab|a)?cc", "acc")
	f.Add("[а-я]x", "яx")
	f.Fuzz(func(t *testing.T, expression, text string) {
		if len(expression) > 128 || len(text) > 4096 {
			return
		}
		re, err := regexp.Compile(expression)
		if err != nil {
			return
		}
		text += strings.Repeat(" .", 4096)
		if !re.MatchString(text) {
			return
		}
		folded, ascii := textmatch.FoldPattern(text)
		if !textmatch.NewPatternFilter(expression).AllowsMatch(t.Context(), text, folded, ascii, textmatch.IndexGrams(folded)) {
			t.Fatalf("filter rejected a real match for %q", expression)
		}
	})
}

func TestStartProbeBudgetFallsBack(t *testing.T) {
	text := strings.Repeat("start ", 3000) + "end\nother"
	filter := textmatch.NewPatternFilter(`start.*end$`)
	folded, ascii := textmatch.FoldPattern(text)
	if !filter.AllowsMatch(t.Context(), text, folded, ascii, textmatch.IndexGrams(folded)) {
		t.Fatal("a probe exhausting the byte budget should defer to RE2")
	}
}

func BenchmarkStartProbeLongLine(b *testing.B) {
	text := strings.Repeat("start ", 1<<17) + "end\nother"
	filter := textmatch.NewPatternFilter(`start.*end$`)
	folded, ascii := textmatch.FoldPattern(text)
	index := textmatch.IndexGrams(folded)
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		filter.AllowsMatch(b.Context(), text, folded, ascii, index)
	}
}
