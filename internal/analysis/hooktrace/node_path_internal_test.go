package hooktrace

import (
	"strings"
	"testing"
)

func TestNodeHookJoinPreservesRootBoundary(t *testing.T) {
	for _, tc := range []struct{ base, suffix, want string }{
		{"/", "./a//b/../c", "/a/c"},
		{"/a/b", "../../c", "/c"},
		{"/a", "../../c", ""},
		{"/", "a/../../b", ""},
		{"/a", ".", "/a"},
		{"/a", "/b", ""},
		{"/a", "a\\b", ""},
		{"/a", "a\x00b", ""},
	} {
		if got := nodeHookJoin(tc.base, tc.suffix); got != tc.want {
			t.Errorf("%q + %q: got %q, want %q", tc.base, tc.suffix, got, tc.want)
		}
	}
}

func BenchmarkNodeHookJoin(b *testing.B) {
	for _, tc := range []struct {
		name string
		n    int
	}{{"short", 1}, {"long", 512}} {
		b.Run(tc.name, func(b *testing.B) {
			suffix := strings.Repeat("a/", tc.n) + "index.js"
			want := "/lib/" + suffix
			b.ReportAllocs()
			for b.Loop() {
				if nodeHookJoin("/lib", suffix) != want {
					b.Fatal("path changed")
				}
			}
		})
	}
}
