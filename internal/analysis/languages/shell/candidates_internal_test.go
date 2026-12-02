package shell

import (
	"regexp"
	"testing"
)

func FuzzProseShellLine(f *testing.F) {
	// The former filter is the oracle for byte boundaries, quoting, and
	// the distinction between shell commands and compound forms in lists.
	prior := regexp.MustCompile(
		"^[\\t ]*(?:[-*+][\\t ]+)?(?:['\"]?(?:curl|wget|r['\"]?m|chmod|git|cp|mv|install|env|command|sudo|bash|sh|echo|printf)\\b|cu\\\\|wg\\\\|\\$\\(|`)" +
			`|^[\t ]*(?:if|for|while|until|case|time|function)\b|^[\t ]*[{(]|^[\t ]*[A-Za-z_][A-Za-z0-9_]*\(\)`,
	)
	for _, line := range []string{
		"", " 	", " 	- printf text", "-printf", "+	{", " ( grouping", "- if true", "function demo",
		"  demo()", "2demo()", "_name2()", "'demo()'", "echoing", "echoé", "echo\xff", "printf_",
		"\"r'm\"", "r'more", "r\"m;", "cu\\rl", "$(", "`", "- `", "'`", "\r\necho", "sh\r\n",
	} {
		f.Add(line)
	}

	f.Fuzz(func(t *testing.T, line string) {
		if got, want := proseShellLine(line), prior.MatchString(line); got != want {
			t.Fatalf("candidate for %q = %t, want %t", line, got, want)
		}
	})
}
