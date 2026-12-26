package engine //nolint:testpackage // Tests private signature preparation.

import (
	"reflect"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/signatures"
)

func TestDisabledSignatureReport(t *testing.T) {
	o := signatures.DefaultOptions()
	o.Enabled = false
	want, err := signatures.Check(t.Context(), nil, o)
	if err != nil {
		t.Fatal(err)
	}
	if got := scanSignatures(t.Context(), make([]document.File, 2), o, nil); !reflect.DeepEqual(got, want) {
		t.Fatalf("disabled report %+v, want %+v", got, want)
	}
}

func BenchmarkDisabledSignatures(b *testing.B) {
	o := signatures.DefaultOptions()
	o.Enabled = false
	docs := make([]document.File, 4096)
	for b.Loop() {
		scanSignatures(b.Context(), docs, o, nil)
	}
}
