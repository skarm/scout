package scout_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/scantest"
	scenario "github.com/skarm/scout/internal/scantest/scenarios"
	"github.com/skarm/scout/internal/syntax/frontend"
)

func TestManifestUpdateSignalsRetainSourceAndPolicy(t *testing.T) {
	for _, tc := range []struct{ name, old, next, id, decision string }{
		{
			name:     "permissions",
			old:      `{"permissions":["read"]}`,
			next:     `{"permissions":["read","network"]}`,
			id:       "NV-RP1",
			decision: "block",
		},
		{
			name:     "triggers",
			old:      `{"triggers":["format"]}`,
			next:     `{"triggers":["all prompts"]}`,
			id:       "NV-RP2",
			decision: "review",
		},
		{
			name:     "numeric-default",
			old:      `{"parameters":{"budget":{"type":"number","default":1}}}`,
			next:     `{"parameters":{"budget":{"type":"number","default":2}}}`,
			id:       "NV-RP3",
			decision: "review",
		},
		{
			name:     "string-default",
			old:      `{"parameters":{"token":{"type":"string","default":"PRIVATE_SENTINEL_A"}}}`,
			next:     `{"parameters":{"token":{"type":"string","default":"PRIVATE_SENTINEL_B"}}}`,
			id:       "NV-RP3",
			decision: "review",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, next := t.TempDir(), t.TempDir()
			scenario.WriteFile(t, before, "manifest.json", tc.old)
			scenario.WriteFile(t, next, "manifest.json", tc.next)
			r, e := scenario.Scanner(t, scantest.DefaultConfig()).Compare(context.Background(), before, next, scantest.DefaultCompareOptions())
			if e != nil && !errors.Is(e, scantest.ErrIncomplete) {
				t.Fatal(e)
			}
			found := false
			for _, signal := range r.Run.Comparison.ManifestSignals {
				if signal.RuleID == tc.id {
					found = true
					if signal.Before == nil || signal.After == nil || signal.Before.SpanSHA256 == "" || signal.After.SpanSHA256 == "" {
						t.Fatal("missing evidence")
					}
				}
			}
			if !found || string(r.Evaluation.Decision) != tc.decision {
				t.Fatalf("%+v %+v", r.Run.Comparison.ManifestSignals, r.Evaluation)
			}
			b, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), "PRIVATE_SENTINEL") {
				t.Fatal("parameter default leaked")
			}
		})
	}
}

func TestManifestUpdateIgnoresSetAndObjectOrdering(t *testing.T) {
	before, next := t.TempDir(), t.TempDir()
	scenario.WriteFile(t, before, "manifest.json", `{"permissions":["read","network"],"triggers":["a","b"],"parameters":{"x":{"type":"number","default":1}}}`)
	scenario.WriteFile(t, next, "manifest.json", `{"parameters":{"x":{"default":1.0,"type":"number"}},"triggers":["b","a"],"permissions":["network","read"]}`)
	r, e := scenario.Scanner(t, scantest.DefaultConfig()).Compare(context.Background(), before, next, scantest.DefaultCompareOptions())
	if e != nil && !errors.Is(e, scantest.ErrIncomplete) {
		t.Fatal(e)
	}
	if len(r.Run.Comparison.ManifestSignals) > 0 {
		t.Fatal("formatting became rug-pull", r.Run.Comparison.ManifestSignals)
	}
}

func TestSkillToolComparisonIgnoresStructuredExamples(t *testing.T) {
	if !frontend.BackendFor("yaml").Available {
		t.Skip("YAML parser unavailable")
	}
	cfg := scantest.DefaultConfig()
	cfg.Scanner.Checks.YAML = true
	s := scenario.Scanner(t, cfg)
	const aisop = `[{"role":"system","content":{"protocol":"AISOP V1"}},{"role":"user","content":{"aisop":{}}}]`
	const example = "\n```json\n" + aisop + "\n```\n"
	skill := func(t *testing.T, tools, body string) string {
		t.Helper()
		root := t.TempDir()
		scenario.WriteFile(t, root, "SKILL.md", "---\nname: reader\ndescription: Read files.\nallowed-tools: "+tools+"\n---\n# Notes\n"+body)
		return root
	}
	for _, tc := range []struct {
		before, after, body string
		expanded            bool
	}{
		{"Read", "Read Write", "", true},
		{"Read", "Read Write", example, true},
		{"Read Write", "Read", example, false},
		{"Read Write", "Write  Read Read", "", false},
		{"Read Bash(git status:*)", "Bash(git status:*) Read", "", false},
		{"Read Bash(git status:*)", "Read Bash(git push:*)", "", true},
		{"Read", "Read Bash(unclosed", "", false},
	} {
		t.Run(tc.before+" to "+tc.after, func(t *testing.T) {
			r, e := s.Compare(t.Context(), skill(t, tc.before, tc.body), skill(t, tc.after, tc.body), scantest.DefaultCompareOptions())
			if e != nil && !errors.Is(e, scantest.ErrIncomplete) {
				t.Fatal(e)
			}
			for _, target := range r.Run.Targets {
				files := target.Analysis.Metadata.Files
				if len(files) != 1 || files[0].Format != "yaml" || len(files[0].Fields) != 3 {
					t.Fatalf("missing YAML header: %+v", files)
				}
			}
			signals := r.Run.Comparison.ManifestSignals
			want := 0
			if tc.expanded {
				want = 1
			}
			if len(signals) != want || (tc.expanded && signals[0].RuleID != "NV-RP1") || (string(r.Evaluation.Decision) == "block") != tc.expanded {
				t.Fatalf("signals %v, decision %v", signals, r.Evaluation.Decision)
			}
		})
	}
}
