package tsconfig_test

import (
	"slices"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/tsconfig"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/report"
)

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
