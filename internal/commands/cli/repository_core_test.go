//go:build coreonly || !cgo

package cli_test

import (
	"testing"

	"github.com/skarm/scout/report"
)

func TestRepositoryParserR14(t *testing.T) {
	d := staticReport(t, 2, worktree(t, map[string]string{".github/workflows/check.yml": "on: push\njobs: {}\n"}))
	a := d.Run.Targets[0].Analysis
	if d.Run.State == report.RunComplete || a.Repository.Entries[0].Gap != "configuration_mapping_unavailable" {
		t.Fatal(a.Repository)
	}
	for _, c := range d.Run.Plan.Checks {
		if c.ID == "yara" && c.Selected {
			t.Fatal(c)
		}
	}
}

func TestRepositoryPluginWithoutParser(t *testing.T) {
	for _, files := range []map[string]string{
		{".opencode/plugins/one.js": `import "./helper.js";`},
		{"opencode.json": `{"plugin":["./demo"]}`, "demo/index.js": "// inert"},
	} {
		d := staticReport(t, 2, worktree(t, files))
		a := d.Run.Targets[0].Analysis
		if d.Run.State == report.RunComplete || a.Coverage.CapturedFiles != len(files) || len(a.Repository.Entries) == 0 {
			t.Fatal(d.Run.State, a.Repository, a.Artifact.Files)
		}
	}
}
