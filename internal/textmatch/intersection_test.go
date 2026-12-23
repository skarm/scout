package textmatch_test

import (
	"testing"

	"github.com/skarm/scout/internal/textmatch"
)

func TestGlobIntersection(t *testing.T) {
	for _, c := range []struct {
		x, y string
		want bool
	}{
		{".?", "*..", false}, {"**/*.go", "src/**", true}, {"a/**/b", "a/b", true}, {"src/?", "src/ab", false}, {"**/*.go", "**/*.md", false}, {"**", "**", true}, {"a*b", "ab*", true}, {"a/*", "a", false},
	} {
		budget := 500
		if ok, known := textmatch.GlobIntersection(c.x, c.y, &budget); !known || ok != c.want {
			t.Fatal(c)
		}
	}
	if _, ok := textmatch.GlobList("x/{a,b},bad{"); ok {
		t.Fatal("unclosed brace")
	}
	if list, ok := textmatch.GlobList("**/*.go,!vendor/**"); ok || len(list) != 1 {
		t.Fatal(list, ok)
	}
	budget := 1
	if _, known := textmatch.GlobIntersection("**", "**", &budget); known {
		t.Fatal("unreported exhaustion")
	}
}
