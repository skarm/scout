package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/scout/report"
)

func importEnvironmentCatalog(t *testing.T, root, filename, source string) string {
	t.Helper()
	input := filepath.Join(t.TempDir(), "capture.json")
	capture := `{"initialize":{"protocolVersion":"2025-11-25","serverInfo":{"name":"catalog","version":"1"},"capabilities":{"tools":{}}},"tools":{"tools":[{"name":"lookup","inputSchema":{"type":"object"}}]}}`
	if err := os.WriteFile(input, []byte(capture), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, filename)
	if code, out := runCheckpoint(t, []string{"mcp", "snapshot", "--source-id", source, "--output", path, input}); code != 0 {
		t.Fatalf("import MCP snapshot: %d %s", code, out)
	}
	return path
}

func TestEnvironmentImportedMCPCatalogs(t *testing.T) {
	root := t.TempDir()
	first := importEnvironmentCatalog(t, root, "first.mcp-snapshot.json", "alpha")
	second := importEnvironmentCatalog(t, root, "saved.json", "beta")
	config := filepath.Join(root, ".mcp.json")
	if err := os.WriteFile(config, []byte(`{"mcpServers":{"alpha":{"command":"never-run"},"other":{"command":"never-run"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "example.md"), []byte("```json\n{\"mcpServers\":{\"demo\":{\"command\":\"never-run\"}}}\n```\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"scan", "--environment", "--profile", "custom", "--checks", "none", "--coverage", "selected", "--format", "json", root}
	code, out := runCheckpoint(t, args)
	var doc report.Document
	if err := json.Unmarshal(out, &doc); err != nil || doc.Validate() != nil || code != 2 {
		t.Fatalf("expected a sealed partial report: %d %v %s", code, err, out)
	}
	env := doc.Run.Environment
	if env == nil || env.Completeness != report.Partial || len(env.Observations) != 1 || len(env.MCPCatalogGaps) != 1 {
		t.Fatalf("unexpected environment: %+v", env)
	}
	gap := env.MCPCatalogGaps[0]
	configData, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if gap.Code != report.EnvironmentMCPCatalogMissing || gap.Path != ".mcp.json" || gap.Source == nil ||
		!strings.Contains(string(configData[gap.Source.ByteStart:gap.Source.ByteEnd]), "other") {
		t.Fatalf("missing catalog did not identify its declaration: %+v", gap)
	}
	observation := env.Observations[0]
	if observation.Kind != report.EnvironmentToolNameCollision || len(observation.Evidence) != 2 {
		t.Fatal(observation)
	}
	paths := []string{observation.Evidence[0].Source.Path, observation.Evidence[1].Source.Path}
	slices.Sort(paths)
	if !slices.Equal(paths, []string{filepath.Base(first), filepath.Base(second)}) {
		t.Fatal("collision lost one catalog", paths)
	}
	for _, item := range observation.Evidence {
		ref := item.Source
		data, err := os.ReadFile(filepath.Join(root, ref.Path))
		if err != nil || string(data[ref.ByteStart:ref.ByteEnd]) != `"lookup"` {
			t.Fatalf("collision lost tool name coordinates: %+v, %v", ref, err)
		}
	}

	bad := filepath.Join(root, "broken.json")
	if err := os.WriteFile(bad, []byte(`{"schema":"scout.mcp-snapshot/v1","tools":[{"name":"lookup"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	importEnvironmentCatalog(t, root, "alias.mcp-snapshot.json", "alpha")
	code, out = runCheckpoint(t, args)
	var incomplete report.Document
	if err := json.Unmarshal(out, &incomplete); err != nil || code != 2 {
		t.Fatalf("expected a partial report: %d %v", code, err)
	}
	if err := incomplete.Validate(); err != nil {
		t.Fatal(err)
	}
	env = incomplete.Run.Environment
	if env == nil || len(env.Observations) != 0 || !slices.Contains(env.Issues, report.EnvironmentMCPCatalogAmbiguous) ||
		!slices.ContainsFunc(env.MCPCatalogGaps, func(g report.EnvironmentMCPCatalogGap) bool {
			return g.Code == report.EnvironmentMCPCatalogUnverified && g.Path == filepath.Base(bad)
		}) {
		t.Fatalf("ambiguous or malformed catalogs were joined: %+v", env)
	}

	rawPath := filepath.Join(root, "raw.json")
	if err := os.WriteFile(rawPath, []byte(`{"result":{"tools":[{"name":"lookup"}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out = runCheckpoint(t, args)
	var mixed report.Document
	if err := json.Unmarshal(out, &mixed); err != nil || mixed.Run.Environment == nil || len(mixed.Run.Environment.Observations) != 1 {
		t.Fatalf("raw array and valid catalog were not joined: %v", err)
	}
	mixedEvidence := mixed.Run.Environment.Observations[0].Evidence
	mixedPaths := []string{mixedEvidence[0].Source.Path, mixedEvidence[1].Source.Path}
	slices.Sort(mixedPaths)
	if !slices.Equal(mixedPaths, []string{filepath.Base(rawPath), filepath.Base(second)}) {
		t.Fatal("an unusable catalog supplied collision evidence", mixedEvidence)
	}

	limitedArgs := append(slices.Clone(args[:len(args)-1]), "--max-file-size", "1", first)
	code, out = runCheckpoint(t, limitedArgs)
	var skipped report.Document
	if err := json.Unmarshal(out, &skipped); err != nil || skipped.Validate() != nil || skipped.Run.Environment == nil || code != 2 ||
		!slices.ContainsFunc(skipped.Run.Environment.MCPCatalogGaps, func(g report.EnvironmentMCPCatalogGap) bool {
			return g.Code == report.EnvironmentMCPCatalogUnverified && g.Path == filepath.Base(first)
		}) {
		t.Fatalf("skipped snapshot did not identify a coverage gap: %d %v", code, err)
	}
}

func TestEnvironmentComparisonRetainsMCPCollisionWhenCatalogCoverageChanges(t *testing.T) {
	root := t.TempDir()
	first := importEnvironmentCatalog(t, root, "a.mcp-snapshot.json", "alpha")
	second := importEnvironmentCatalog(t, root, "b.mcp-snapshot.json", "beta")
	snapshot := filepath.Join(t.TempDir(), "saved.json")
	roots := []string{"--root", "first=" + first, "--root", "second=" + second, "--coverage", "selected"}
	_, out := runCheckpoint(t, checkpointArgs("create", snapshot, roots...))
	var saved report.Document
	if err := json.Unmarshal(out, &saved); err != nil || saved.Validate() != nil || saved.Run.Environment == nil || len(saved.Run.Environment.Observations) != 1 {
		t.Fatalf("checkpoint omitted imported collision: %v", err)
	}
	_, out = runCheckpoint(t, checkpointArgs("compare", snapshot, roots...))
	persistent := comparisonResult(t, out).Relationships
	if persistent.Persistent != 1 || len(persistent.Changes) != 1 || persistent.Changes[0].Kind != report.EnvironmentToolNameCollision {
		t.Fatalf("unchanged collision: %+v", persistent)
	}
	baseline, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, before, after    string
		persistent, unverified int
	}{
		{"equivalent JSON name", `"lookup"`, `"look\u0075p"`, 1, 0},
		{"changed source ID", `"beta"`, `"gamma"`, 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := bytes.Replace(baseline, []byte(tc.before), []byte(tc.after), 1)
			if bytes.Equal(baseline, candidate) {
				t.Fatal("fixture did not change")
			}
			if err := os.WriteFile(second, candidate, 0o600); err != nil {
				t.Fatal(err)
			}
			_, out := runCheckpoint(t, checkpointArgs("compare", snapshot, roots...))
			delta := comparisonResult(t, out).Relationships
			if delta.Persistent != tc.persistent || delta.Unverified != tc.unverified {
				t.Fatalf("wrong collision identity: %+v", delta)
			}
		})
	}
	if err := os.WriteFile(second, []byte(`{"schema":"scout.mcp-snapshot/v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := runCheckpoint(t, checkpointArgs("compare", snapshot, roots...))
	current := comparisonResult(t, out)
	if code != 2 || current.Relationships.Unverified != 1 || current.Relationships.NotObserved != 0 ||
		current.Current == nil || !slices.Contains(current.Current.Run.Environment.Issues, report.EnvironmentMCPCatalogUnverified) {
		t.Fatalf("invalid catalog concealed the saved collision: %d %+v", code, current.Relationships)
	}
	for _, format := range []string{"text", "markdown", "sarif"} {
		args := append(slices.Clone(roots), "--format", format)
		code, out = runCheckpoint(t, checkpointArgs("compare", snapshot, args...))
		if code != 2 || !bytes.Contains(out, []byte(report.EnvironmentMCPCatalogUnverified)) ||
			!bytes.Contains(out, []byte(report.EnvironmentToolNameCollision)) {
			t.Fatalf("%s omitted catalog coverage or collision: %d", format, code)
		}
	}
}

func TestEnvironmentReportsRecognizedMCPCatalogBeyondMetadataLimit(t *testing.T) {
	root := t.TempDir()
	for i := range 512 {
		dir := filepath.Join(root, fmt.Sprintf("%03d", i))
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "plugin.json"), []byte(`{"name":"example","version":"1.0.0"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	catalog := filepath.Base(importEnvironmentCatalog(t, root, "z-catalog.json", "alpha"))
	code, out := runCheckpoint(t, []string{"scan", "--environment", "--profile", "custom", "--checks", "none", "--coverage", "selected", "--format", "json", root})
	var doc report.Document
	if err := json.Unmarshal(out, &doc); err != nil || doc.Validate() != nil || doc.Run.Environment == nil || code != 2 {
		t.Fatalf("expected a sealed partial report: %d %v", code, err)
	}
	metadata := doc.Run.Targets[0].Analysis.Metadata
	if metadata.Completeness != report.Partial || len(metadata.Files) != 512 {
		t.Fatalf("fixture did not reach the metadata cap: %s (%d records)", metadata.Completeness, len(metadata.Files))
	}
	if !slices.ContainsFunc(doc.Run.Environment.MCPCatalogGaps, func(g report.EnvironmentMCPCatalogGap) bool {
		return g.Code == report.EnvironmentMCPCatalogUnverified && g.Path == catalog
	}) {
		t.Fatalf("recognized catalog lost its coverage gap: %+v", doc.Run.Environment.MCPCatalogGaps)
	}
}
