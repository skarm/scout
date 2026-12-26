package supplychain

import (
	"regexp"
	"testing"
)

func FuzzSourceTextGrammars(f *testing.F) {
	cases := []struct {
		pattern string
		match   func(string) bool
	}{
		// Unicode White_Space boundaries. Short options may take an attached value.
		{pattern: `(?:^|[\s\v\x85\p{Z}])(?:-[if]|--(?:index-url|extra-index-url|find-links)(?:$|[=\s\v\x85\p{Z}]))`, match: requirementsSourceFlag},
		{pattern: `^[#;]`, match: sourceConfigComment},
	}
	oracle := make([]*regexp.Regexp, len(cases))
	for i, tc := range cases {
		oracle[i] = regexp.MustCompile(tc.pattern)
	}
	for _, s := range []string{"-ihttps://example.invalid", "-f/dir", "-i\turl", "x\u00a0--find-links=dir", "x#--index-url", "--index-url-suffix"} {
		f.Add(s)
	}
	for _, s := range []string{"", "\n", "\r\n\r\n", "a\r\nb\rc\nd\u0085e\u2028f\u2029g", "\xff\r\n\xc2\x85\xff", `a 'quoted "string"'`, "\"open", ":--:", "\t:-:\t", "python3\nanything", "-i ", "abc--index-url", "#comment", "1.x.3", "ax", "*.x", "~\n", "~/\n", "~anything", "case", "forecast", "some.return"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for i, tc := range cases {
			if got, want := tc.match(s), oracle[i].MatchString(s); got != want {
				t.Fatalf("%s %q: got %v want %v", tc.pattern, s, got, want)
			}
		}
	})
}
