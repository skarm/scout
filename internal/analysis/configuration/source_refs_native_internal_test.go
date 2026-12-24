//go:build !coreonly && cgo

package configuration

import (
	"strings"
	"testing"
)

func TestTraceSourceRefCachePreservesAllSpans(t *testing.T) {
	s, _ := mutationScript(t, strings.Repeat("x.run();\n", 500))
	var nodes []*jsNode
	var visit func(*jsNode)
	visit = func(n *jsNode) {
		if n.End > n.Start {
			nodes = append(nodes, n)
		}
		for _, child := range n.Children {
			visit(child)
		}
	}
	visit(s.root)
	for pass := range 2 {
		for i, n := range nodes {
			want := s.sourceRef(n)
			if got := s.ref(n); got != want || got.ByteStart != n.Start || got.ByteEnd != n.End {
				t.Fatalf("pass %d node %d got %+v want %+v", pass, i, got, want)
			}
		}
	}
	if len(s.refs) == 0 || len(s.refs) >= len(nodes) {
		t.Fatal("expected both cached and uncached nodes")
	}
}
