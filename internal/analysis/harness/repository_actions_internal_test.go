package harness

import (
	"slices"
	"testing"

	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

// Exercise the adapter's normalized mapping independently of YAML availability.
func adapterFile(t *testing.T, name, text string) *repoFile {
	t.Helper()
	view, err := source.NewView(text, []source.Span{{Start: 0, End: len(text)}})
	if err != nil {
		t.Fatal(err)
	}
	r := &report.Repository{}
	f := repoFile{RepositoryBuilder: NewRepositoryBuilder(t.Context(), r), name: name, host: artifact.RepositoryHost(name), file: artifact.NewFile(name, []byte(text), false), root: "."}
	f.unit.View = view
	return &f
}

func actionEntries(t *testing.T, name, text string) []report.RepositoryEntry {
	t.Helper()
	root, err := jsonconfig.Parse(t.Context(), text)
	if err != nil {
		t.Fatal(err)
	}
	f := adapterFile(t, name, text)
	f.actions(root)
	for _, c := range f.graph.Components {
		if c.Source == nil || c.Source.SpanSHA256 != artifact.Hash([]byte(text[c.Source.ByteStart:c.Source.ByteEnd])) {
			t.Fatal("unbound source", c)
		}
	}
	return f.report.Entries
}

func TestWorkflowDeclarationsPreserveConditionsAndScopes(t *testing.T) {
	entries := actionEntries(t, ".github/workflows/test.yml", `{
 "on":{"pull_request":{"types":["opened"]},"push":{"paths":["lib/**"]}},
 "env":{"TOKEN":"secrets.EXAMPLE"},"permissions":{"contents":"read"},
 "jobs":{
   "reuse":{"uses":"./.github/workflows/local.yml","secrets":"inherit"},
   "check":{"runs-on":"linux","permissions":{},"if":"success()","steps":[
     {"run":"echo test","if":"unknown()"},
     {"uses":"org/tool@refs/tags/v1","with":{"input":["secrets.KEY"]}},
     {"uses":"org/tool@refs/heads/main","run":"echo test"},
     {"uses":"org/tool@0123456789012345678901234567890123456789"}
   ]}
 }}`)
	for event, signal := range map[string]string{"events": "types", "env": "secret_reference", "external_tag": "secret_reference", "job": "conditional"} {
		if !slices.ContainsFunc(entries, func(e report.RepositoryEntry) bool { return e.Event == event && slices.Contains(e.Signals, signal) }) {
			t.Errorf("missing %s signal on %s", signal, event)
		}
	}
	byEvent := map[string]report.RepositoryEntry{}
	for _, e := range entries {
		byEvent[e.Event] = e
	}
	if byEvent["run"].Gap != "unknown_workflow_condition" || byEvent["external_branch"].Gap != "ambiguous_step" || !byEvent["external_commit"].External || byEvent["uses_local"].Condition != "reusable_workflow" || byEvent["workflow"].Condition != "declared" {
		t.Fatalf("workflow declarations: %+v", entries)
	}
}

func TestActionImplementationAndInvalidSteps(t *testing.T) {
	for _, tc := range []struct{ text, event, gap string }{
		{`{}`, "unknown", "missing_action_runs"},
		{`{"runs":{}}`, "unknown", "unsupported_action"},
		{`{"runs":{"image":"docker://example.invalid/image"}}`, "image", ""},
		{`{"runs":{"main":"index.js"}}`, "main", ""},
		{`{"runs":{"steps":[{}]}}`, "unknown", "unknown_step"},
		{`{"runs":{"steps":[{"uses":""}]}}`, "external_revision_unknown", "invalid_action"},
	} {
		entries := actionEntries(t, ".github/actions/local/action.yml", tc.text)
		if len(entries) != 1 || entries[0].Gap != tc.gap || entries[0].Event != tc.event {
			t.Errorf("%s: %+v", tc.text, entries)
		}
	}
}

func TestWorkflowEventShapes(t *testing.T) {
	for _, tc := range []struct {
		on, gap string
		signals []string
	}{
		{`["push","push","custom"]`, "", []string{"push", "other_event"}},
		{`[]`, "invalid_workflow_event", nil},
		{`[false]`, "invalid_workflow_event", nil},
	} {
		es := actionEntries(t, ".github/workflows/test.yml", `{"on":`+tc.on+`,"jobs":{"test":{"steps":false}}}`)
		if len(es) != 3 || es[0].Gap != tc.gap || !slices.Equal(es[0].Signals, tc.signals) || es[2].Gap != "invalid_steps" {
			t.Errorf("%s: %+v", tc.on, es)
		}
	}
}

func TestRepositoryModuleOperands(t *testing.T) {
	for _, tc := range []struct{ arg, kind, gap, path string }{
		{`"./helper.js"`, scriptsyntax.KindString, "", "lib/helper.js"},
		{`"./helper"`, scriptsyntax.KindString, "module_extension_unverified", ""},
		{"variable", scriptsyntax.KindIdentifier, "dynamic_module", ""},
		{`"package"`, scriptsyntax.KindString, "", ""},
	} {
		text := "require(" + tc.arg + ")"
		f := adapterFile(t, "lib/main.js", text)
		f.scriptLinks(&scriptsyntax.Node{Kind: scriptsyntax.KindCallExpression, End: len(text), Children: []*scriptsyntax.Node{
			{Field: "function", Kind: scriptsyntax.KindIdentifier, End: 7},
			{Field: "arguments", Children: []*scriptsyntax.Node{
				{Start: 7, End: 8}, {Kind: tc.kind, Start: 8, End: len(text) - 1}, {Start: len(text) - 1, End: len(text)},
			}},
		}})
		if tc.path != "" {
			if len(f.links) != 1 || f.links[0].name != tc.path || f.links[0].role != "script_import" {
				t.Errorf("%s links: %+v", text, f.links)
			}
		} else if len(f.links) != 0 {
			t.Errorf("unexpected links for %s", text)
		}
		if tc.gap != "" && (len(f.report.Entries) != 1 || f.report.Entries[0].Gap != tc.gap) {
			t.Errorf("%s gap: %+v", text, f.report.Entries)
		}
		if tc.gap == "" && tc.path == "" && len(f.report.Entries) != 0 {
			t.Error("external package treated as a local import")
		}
	}
}

func TestRepositoryPathPatterns(t *testing.T) {
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{`["src/**","tests/**"]`, true}, {`"*.go"`, true}, {`[]`, false}, {`[" "]`, false}, {`[1]`, false},
	} {
		n, err := jsonconfig.Parse(t.Context(), tc.value)
		if err != nil {
			t.Fatal(err)
		}
		if repoPatterns(n) != tc.valid {
			t.Errorf("pattern %s", tc.value)
		}
	}
}
