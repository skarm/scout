package bundle //nolint:testpackage // Measures the private address resolver.

import (
	"strconv"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
)

func BenchmarkResolveLocal(b *testing.B) {
	addresses := make(map[string]document.Address)
	for i := range 4096 {
		name := strconv.Itoa(i)
		addresses[name] = document.Address{Namespace: "root", Name: name}
	}
	for _, count := range []int{1, 256} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			for b.Loop() {
				a := bundleAnalysis{addresses: addresses}
				for range count {
					if a.resolveLocal("0", "missing") != nil {
						b.Fatal("unexpected match")
					}
				}
			}
		})
	}
}

func TestLocalAddressAmbiguity(t *testing.T) {
	a := document.Address{Namespace: "one", Name: "helper"}
	other := document.Address{Namespace: "two", Name: "helper"}
	b := bundleAnalysis{addresses: map[string]document.Address{"first": a, "duplicate": a, "second": other}}
	for range 20 {
		if b.localName(a) != "" || b.localName(other) != "second" {
			t.Fatal("ambiguous or cross-namespace lookup")
		}
	}
}
