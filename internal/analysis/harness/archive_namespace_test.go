package harness_test

import (
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/harness"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/report"
)

func TestArchiveNamedSnapshotKeepsDistinctPluginNamespace(t *testing.T) {
	const manifest = "fixture/.claude-plugin/plugin.json"
	const member = report.ObjectPathPrefix + "fixture/manifest.json"
	root := artifact.NewFile(manifest, []byte(`{"name":"root-fixture"}`), false)
	carrier := artifact.NewFile("snapshot", []byte("Synthetic capture inventory"), false)
	derived := artifact.NewFile(member, []byte(`{"name":"archive-fixture"}`), false)
	inventory := []report.File{root.Metadata(), carrier.Metadata()}
	extraction := report.ExtractionReport{Objects: []report.DerivedObject{{
		ParentPath: carrier.Metadata().Path, MemberName: manifest,
		File: derived.Metadata(), Role: "archive_member", ExtractorID: "zip32",
	}}}
	docs := document.PrepareAll(t.Context(), []artifact.File{root, carrier, derived})
	locations := document.CapturedAddresses(docs, extraction)
	if locations[root.Metadata().Path].Namespace == locations[member].Namespace {
		t.Error("standalone and archive files share a namespace")
	}
	graph := harness.Discover(t.Context(), inventory, docs, extraction, report.HarnessOptions{})
	if len(graph.Plugins) != 2 {
		t.Fatalf("expected both plugin interpretations, got %+v", graph.Plugins)
	}
	ids := map[string]bool{}
	declared := map[string]bool{}
	for _, p := range graph.Plugins {
		if ids[p.ID] {
			t.Fatal("different packages have one plugin identity")
		}
		ids[p.ID] = true
		for _, name := range p.Manifests {
			declared[name] = true
		}
	}
	if !declared[manifest] || !declared[member] {
		t.Fatal("missing manifest provenance", declared)
	}
}

func TestArchiveLinksTracedHandlerByCapturedPath(t *testing.T) {
	const prefix = report.ObjectPathPrefix + "fixture/"
	carrier := artifact.NewFile("fixture.zip", []byte("Synthetic capture inventory"), false)
	files := make([]artifact.File, 1, 4)
	files[0] = carrier
	var extraction report.ExtractionReport
	for _, item := range []struct{ name, body string }{
		{"p/.claude-plugin/plugin.json", `{"name":"fixture"}`},
		{"p/hooks/hooks.json", `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"cd \"$CLAUDE_PLUGIN_ROOT\" && bash ./start.sh"}]}]}}`},
		{"p/start.sh", "echo ready\n"},
	} {
		member := artifact.NewFile(prefix+item.name, []byte(item.body), false)
		files = append(files, member)
		extraction.Objects = append(extraction.Objects, report.DerivedObject{
			ParentPath: carrier.Metadata().Path, MemberName: item.name, File: member.Metadata(), Role: "archive_member", ExtractorID: "zip32",
		})
	}
	g, _, hooks := harness.DiscoverWithHookSources(t.Context(), []report.File{carrier.Metadata()}, document.PrepareAll(t.Context(), files), extraction, report.HarnessOptions{})
	if len(hooks.Paths) != 1 || hooks.Paths[0].Target != prefix+"p/start.sh" || !hasNode(g, "handler", prefix+"p/start.sh", "") ||
		!hasReference(g, report.ReferenceResolved, "captured_handler_not_runtime_proof") {
		t.Fatalf("missing archived handler: %+v %+v", hooks.Paths, g.References)
	}
}
