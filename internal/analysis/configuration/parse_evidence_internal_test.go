//go:build !coreonly && cgo

package configuration

import (
	"strings"
	"testing"

	"github.com/skarm/scout/report"
)

func TestParseEvidence(t *testing.T) {
	for _, tc := range []struct{ code, success, failure string }{
		{`const x=codec.safeParse(item); if(x.success) ok(); else fail();`, "ok();", "else fail();"},
		{`const x=codec.safeParse(item); if(!x.success) fail(); else ok();`, "else ok();", "fail();"},
		{`const x=codec.safeParse(item); if(!x.success) fail();`, "", "fail();"},
		{`const x=codec.safeParse(item); if(x.success) ok();`, "ok();", ""},
		{`const x=codec.safeParse(...values); if(x.success) ok();`, "", ""},
		{`const x=codec.parse(item); if(x.success) ok();`, "", ""},
		{`const x=codec.safeParse(item); if(x.success && flag) ok();`, "", ""},
		{`let x=codec.safeParse(item); x=other; if(x.success) ok();`, "", ""},
		{`const x=codec.safeParse(item); x.success=true; if(x.success) ok();`, "", ""},
		{`const x=codec.safeParse(item); {const x=other;if(x.success) ok();}`, "", ""},
	} {
		t.Run(tc.code, func(t *testing.T) {
			s, _ := mutationScript(t, tc.code)
			f := frame{s: s, x: &fsTrace{tool: &report.Registration{}}}
			for n := range s.scopes {
				if n.Kind == "if_statement" {
					f.observeParse(n)
					f.observeParse(n)
				}
			}
			got := f.x.tool.Parses
			if tc.success == "" && tc.failure == "" {
				if len(got) != 0 {
					t.Fatal("unconfirmed binding")
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("expected one test, got %d", len(got))
			}
			v := got[0]
			text := func(ref *report.SourceRef) string {
				if ref == nil {
					return ""
				}
				if ref.SpanSHA256 == "" || ref.Path != "input.ts" {
					t.Fatal("missing source identity")
				}
				return tc.code[ref.ByteStart:ref.ByteEnd]
			}
			if text(&v.Location) != "codec.safeParse(item)" || text(&v.Schema) != "codec" || text(&v.Value) != "item" || !strings.Contains(text(&v.Test), "x.success") || text(v.Success) != tc.success || text(v.Error) != tc.failure {
				t.Fatalf("invalid evidence %+v", v)
			}
		})
	}
}

func TestParseEvidenceLimit(t *testing.T) {
	s, _ := mutationScript(t, `const x=codec.safeParse(item);`+strings.Repeat(`if(x.success) ok();`, maxParseEvidence+1))
	f := frame{s: s, x: &fsTrace{tool: &report.Registration{}}}
	for _, n := range s.root.Children {
		f.observeParse(n)
	}
	if len(f.x.tool.Parses) != maxParseEvidence || !f.x.limited {
		t.Fatal("missing bounded evidence or limit indication")
	}
}
