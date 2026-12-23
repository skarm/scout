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
