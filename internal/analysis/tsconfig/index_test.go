package tsconfig_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/tsconfig"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/report"
)

func TestInheritedPatternGapUsesDeclaringConfig(t *testing.T) {
	const (
		pattern = `"../app/src/{a,b}.ts"`
		base    = `{"compilerOptions":{"rootDir":"../app/src","outDir":"../app/dist"},"files":["../app/src/b.ts"],"include":[` + pattern + `]}`
		child   = `{"extends":"../configs/base.json"}`
	)
	docs := make([]document.File, 0, 5)
	for name, text := range map[string]string{
		"configs/base.json": base, "app/tsconfig.json": child, "app/package.json": "{}",
		"app/src/a.ts": "export const a=1", "app/src/b.ts": "export const b=2",
	} {
		docs = append(docs, document.Prepare(t.Context(), artifact.NewFile(name, []byte(text), false)))
	}
	addr := document.CapturedAddresses(docs, report.ExtractionReport{})
	var a report.Assessment
	x := tsconfig.Build(t.Context(), docs, addr, &a)
	x.SourceCandidates(addr["app/package.json"], "dist/a.js", "main", 0, 1)
	start := strings.Index(base, pattern)
	want := report.AnalysisGap{Area: "resolution", Check: "tsconfig", Path: "configs/base.json", Reason: "unsupported_project_pattern", Start: start, End: start + len(pattern)}
	if len(a.Gaps) != 1 || a.Gaps[0] != want || len(a.SourceCandidates) != 0 {
		t.Fatalf("gaps %+v, want %+v, candidates %d", a.Gaps, want, len(a.SourceCandidates))
	}
	// Explicit files still resolve, but their dependent project remains incomplete.
	x.SourceCandidates(addr["app/package.json"], "dist/b.js", "bin", 0, 1)
	if len(a.SourceCandidates) != 1 || a.SourceCandidates[0].Source != "app/src/b.ts" {
		t.Fatalf("candidates %+v", a.SourceCandidates)
	}
	project := a.SourceCandidates[0].Project
	if project == nil || !project.Unresolved || len(project.Inputs) != 2 || !project.Inputs[1].Unresolved || project.Inputs[1].Path != "app/tsconfig.json" {
		t.Fatalf("dependent project lost unresolved pattern: %+v", project)
	}
}

func TestInheritedMapping(t *testing.T) {
	docs := make([]document.File, 0, 4)
	for name, text := range map[string]string{
		"tsconfig.base.json": `{ // base
 "compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"],"@/nested/*":["other/*"]}},}`,
		"app/tsconfig.json": `{"extends":"../tsconfig.base","references":[{"path":"../absent"}]}`,
		"app/main.ts":       "", "other/item.ts": "",
	} {
		docs = append(docs, document.Prepare(t.Context(), artifact.NewFile(name, []byte(text), false)))
	}
	addr := document.CapturedAddresses(docs, report.ExtractionReport{})
	var a report.Assessment
	x := tsconfig.Build(t.Context(), docs, addr, &a)
	loc := addr["app/main.ts"]
	got := x.Candidates(loc, "@/nested/item")
	if !slices.Contains(got, "other/item") || x.Target(loc, got[0]) != "other/item.ts" {
		t.Fatalf("mapping: %v", got)
	}
	if len(a.Gaps) != 1 || a.Gaps[0].Reason != "config_not_captured" {
		t.Fatalf("gaps: %+v", a.Gaps)
	}
}

func TestReferenceCycleAndBuiltins(t *testing.T) {
	docs := make([]document.File, 0, 4)
	for name, text := range map[string]string{
		"app/tsconfig.json": `{"compilerOptions":{"baseUrl":"../src"},"references":[{"path":"../src"}]}`,
		"src/tsconfig.json": `{"references":[{"path":"../app"}]}`,
		"src/fs.ts":         "export const fs = 1", "app/main.ts": "import fs from 'node:fs'",
	} {
		docs = append(docs, document.Prepare(t.Context(), artifact.NewFile(name, []byte(text), false)))
	}
	addr := document.CapturedAddresses(docs, report.ExtractionReport{})
	var a report.Assessment
	x := tsconfig.Build(t.Context(), docs, addr, &a)
	loc := addr["app/main.ts"]
	if len(a.Gaps) != 1 || a.Gaps[0].Reason != "config_cycle" || len(x.Candidates(loc, "node:fs")) != 0 || !slices.Contains(x.Candidates(loc, "fs"), "src/fs") {
		t.Fatalf("resolution %+v", a)
	}
}

func TestSourceCandidateProjectInputs(t *testing.T) {
	for _, tc := range []struct {
		name, base string
		partial    bool
	}{
		{"complete", `{"compilerOptions":{"module":"NodeNext"}}`, false},
		{"missing", "", true},
		{"invalid", `null`, true},
		{"valid_flags", `{"compilerOptions":{"allowJs":true,"emitDeclarationOnly":false,"noEmit":false}}`, false},
		{"invalid_no_emit", `{"compilerOptions":{"noEmit":"false"}}`, true},
		{"invalid_allow_js", `{"compilerOptions":{"allowJs":1}}`, true},
		{"invalid_declaration", `{"compilerOptions":{"emitDeclarationOnly":[]}}`, true},
		{"invalid_options", `{"compilerOptions":"noEmit"}`, true},
		{"cycle", `{"extends":"./build.json"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts := map[string]string{
				"shared/build.json":         `{"extends":"./base.json","compilerOptions":{"rootDir":"../app/src","outDir":"../app/lib"},"include":["../app/src/*.ts"]}`,
				"app/tsconfig.json":         `{"extends":["../shared/build.json","./overrides.json"],"references":[{"path":"helpers"}]}`,
				"app/overrides.json":        `{"compilerOptions":{"outDir":"./dist"}}`,
				"app/helpers/tsconfig.json": `{"compilerOptions":{"noEmit":true}}`,
				"app/package.json":          "{}",
				"app/src/cli.ts":            "export const a=1",
				"other/base.json":           `{"compilerOptions":{"noEmit":true}}`,
			}
			if tc.base != "" {
				texts["shared/base.json"] = tc.base
			}
			docs := make([]document.File, 0, len(texts))
			for name, text := range texts {
				docs = append(docs, document.Prepare(t.Context(), artifact.NewFile(name, []byte(text), false)))
			}
			addr := document.CapturedAddresses(docs, report.ExtractionReport{})
			addr["other/base.json"] = document.Address{Namespace: "unrelated", Name: "shared/base.json"}
			var a report.Assessment
			x := tsconfig.Build(t.Context(), docs, addr, &a)
			x.SourceCandidates(addr["app/package.json"], "dist/cli.js", "bin", 0, 1)
			if len(a.SourceCandidates) != 1 {
				t.Fatalf("candidates %+v gaps %+v", a.SourceCandidates, a.Gaps)
			}
			v := a.SourceCandidates[0]
			if v.Source != "app/src/cli.ts" || v.Project == nil || v.Project.Unresolved != tc.partial || v.Project.SourceSHA256 != artifact.Hash([]byte(texts[v.Source])) || v.Project.ManifestSHA256 != artifact.Hash([]byte(texts[v.Manifest])) {
				t.Fatal(v.Project)
			}
			parents := v.Project.Inputs[len(v.Project.Inputs)-1]
			if parents.Path != "app/tsconfig.json" || !slices.Equal(parents.Extends, []string{"shared/build.json", "app/overrides.json"}) {
				t.Fatal(parents)
			}
			for _, c := range v.Project.Inputs {
				if c.SHA256 != artifact.Hash([]byte(texts[c.Path])) || c.Path == "app/helpers/tsconfig.json" || c.Path == "other/base.json" {
					t.Fatal(c)
				}
			}
			if tc.partial != (len(a.Gaps) > 0) {
				t.Fatal(a.Gaps)
			}
		})
	}
}

func TestProjectDotAndInvalidSettings(t *testing.T) {
	for _, dir := range []string{"", "app/", "app.v1/"} {
		for _, tc := range []struct {
			name, options, lists string
			want                 int
			partial              bool
		}{
			{"root", "", "", 1, false},
			{"exclude", "", `,"exclude":["."]`, 0, false},
			{"exact files", "", `,"files":["."],"exclude":["."]`, 0, false},
			{"explicit file", "", `,"files":["src/index.ts"],"exclude":["."]`, 1, false},
			{"refs", "", `,"references":5`, 1, true},
			{"base", `,"baseUrl":5`, "", 1, true},
			{"paths", `,"paths":{"@/*":["src/*",5]}`, "", 1, true},
			{"multiple stars", `,"paths":{"@/*":["src/**"]}`, "", 1, true},
			{"absolute path", `,"paths":{"@/*":["/external/*"]}`, "", 1, true},
			{"valid", `,"baseUrl":".","paths":{"@/*":["src/*"]}`, `,"references":[]`, 1, false},
		} {
			t.Run(dir+tc.name, func(t *testing.T) {
				config := `{"compilerOptions":{"rootDir":"src","outDir":"dist"` + tc.options + `},"include":["."]` + tc.lists + `}`
				docs := make([]document.File, 0, 3)
				for name, text := range map[string]string{"tsconfig.json": config, "src/index.ts": "export const a=1", "package.json": `{"main":"dist/index.js"}`} {
					docs = append(docs, document.Prepare(t.Context(), artifact.NewFile(dir+name, []byte(text), false)))
				}
				addr := document.CapturedAddresses(docs, report.ExtractionReport{})
				var a report.Assessment
				x := tsconfig.Build(t.Context(), docs, addr, &a)
				x.SourceCandidates(addr[dir+"package.json"], "dist/index.js", "main", 0, 1)
				if len(a.SourceCandidates) != tc.want || (len(a.Gaps) > 0) != tc.partial {
					t.Fatalf("candidates %+v gaps %+v", a.SourceCandidates, a.Gaps)
				}
				if tc.want > 0 {
					v := a.SourceCandidates[0]
					if v.Source != dir+"src/index.ts" || v.Project == nil || v.Project.Unresolved != tc.partial {
						t.Fatal(v)
					}
				}
			})
		}
	}
}
