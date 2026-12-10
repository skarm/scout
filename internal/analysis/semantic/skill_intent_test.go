package semantic_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/analysis/semantic"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/knowledge"
	"github.com/skarm/scout/report"
	"github.com/skarm/scout/review"
)

func TestStandaloneIntentIncludesOnlyLinkedCapturedImplementation(t *testing.T) {
	const skill = "preview/SKILL.md"
	const script = "preview/scripts/preview.py"
	const config = "preview/config/preview.json"
	manifest := "Read-only preview. See [the `helper`](./scripts/preview.py#L1) and `scripts/preview.py`.\n" +
		"[Notes](notes.md) · [Other skill](nested/helper.py) · [Other package](plugin/work.py) · [Outside](../work.py) · [Remote](https://example.invalid/scripts/preview.py).\n" +
		"![`other.py`](other.py) \\[escaped](other.py) `[example label](other.py)` <!-- [comment](other.py) -->\n\n" +
		"See `` `[example](other.py)` `` or `multi-line prose\n[example](other.py)` or <span title=\"[HTML attribute](other.py)\">markup</span>.\n\n" +
		"```md\n<!-- unclosed markup in an example\n[code example](other.py)\n```\n" +
		"The \\` character is a backtick. Use `scripts/preview.py`.\n\nLiteral stray backtick: `.\n\nUse `config/preview.json`.\n"
	inputs := map[string]string{
		skill: manifest, script: "from pathlib import Path\nPath('draft.txt').write_text('Draft')\n", config: `{"preview":true}`,
		"preview/other.py": "print('unlinked')\n", "preview/notes.md": "Local notes.\n", "work.py": "print('outside')\n",
		"preview/nested/SKILL.md": "Nested skill.\n", "preview/nested/helper.py": "print('nested')\n",
		"preview/plugin/qwen-extension.json": `{"name":"nested-plugin"}`, "preview/plugin/work.py": "print('plugin')\n",
	}
	files := make([]artifact.File, 0, len(inputs))
	for path, text := range inputs {
		files = append(files, artifact.NewFile(path, []byte(text), false))
	}
	graph := report.ComponentGraph{
		Components: []report.Component{{ID: "preview", Kind: report.ComponentSkill, Path: skill}},
		Plugins: []report.PluginInterpretation{{
			ID: "plugin", Namespace: artifact.RootNamespace, Root: "preview/plugin", Manifests: []string{"preview/plugin/qwen-extension.json"},
		}},
	}
	var reviewed bool
	provider := provider{fn: func(_ context.Context, payload []byte) (review.Completion, error) {
		req := parseRequest(t, payload)
		if req.Mode != knowledge.ModeIntent || req.ScopeID != "preview" {
			return emptyCompletion(t, req), nil
		}
		reviewed = true
		if len(req.Excerpts) != 3 || req.Excerpts[0].Path != skill || req.Excerpts[1].Path != script || req.Excerpts[2].Path != config {
			t.Fatalf("unexpected intent inputs: %+v", req.Excerpts)
		}
		var citations []review.Citation
		for _, excerpt := range req.Excerpts {
			original := inputs[excerpt.Path]
			if excerpt.Text != original[excerpt.ByteStart:excerpt.ByteEnd] || excerpt.SHA256 != artifact.Hash([]byte(excerpt.Text)) {
				t.Fatalf("excerpt lacks original coordinates: %+v", excerpt)
			}
			citations = append(citations, review.Citation{ExcerptID: excerpt.ID, SHA256: excerpt.SHA256})
		}
		reply := responseFixture(req)
		reply.Proposals = []review.Proposal{{Reason: "description_behavior_mismatch", Severity: "medium", Evidence: citations}}
		return review.Completion{Output: encoded(t, reply)}, nil
	}}
	got := semantic.Run(t.Context(), files, graph, nil, "snapshot", options(), provider)
	if !reviewed || got.Completeness != report.Complete || len(got.Proposals) != 1 || len(got.ProposalAssessments) != 1 {
		t.Fatalf("linked intent proposal did not complete verification: gaps=%+v outcomes=%+v", got.Gaps, got.Outcomes)
	}
	for _, want := range []string{skill, script, config} {
		if !slices.ContainsFunc(got.Proposals[0].Evidence, func(ref report.SourceRef) bool { return ref.Path == want }) {
			t.Fatalf("missing evidence for %s: %+v", want, got.Proposals[0].Evidence)
		}
	}
}

func TestStandaloneIntentRetainsShortConfigWhenLinkedScriptExceedsBudget(t *testing.T) {
	const skill = "SKILL.md"
	const script = "scripts/preview.py"
	const config = "config.json"
	manifest := strings.Repeat("`x` ", 128) + "Use `scripts/preview.py` and [settings](config.json). See `missing.toml` for overrides."
	long := strings.Repeat("# Пример UTF-8\n", 80)
	settings := `{"preview":true}`
	files := []artifact.File{
		artifact.NewFile(skill, []byte(manifest), false),
		artifact.NewFile(script, []byte(long), false),
		artifact.NewFile(config, []byte(settings), false),
	}
	graph := report.ComponentGraph{Components: []report.Component{{ID: "preview", Kind: report.ComponentSkill, Path: skill}}}
	o := options()
	o.ChunkBytes = 768
	var reviewed bool
	provider := provider{fn: func(_ context.Context, payload []byte) (review.Completion, error) {
		req := parseRequest(t, payload)
		if req.Mode == knowledge.ModeIntent {
			reviewed = true
			var scriptPrefix, configContext string
			var size int
			for _, excerpt := range req.Excerpts {
				size += len(excerpt.Text)
				switch excerpt.Path {
				case script:
					if excerpt.ByteStart != len(scriptPrefix) || long[excerpt.ByteStart:excerpt.ByteEnd] != excerpt.Text {
						t.Fatal("script excerpt lost source coordinates")
					}
					scriptPrefix += excerpt.Text
				case config:
					configContext += excerpt.Text
				}
			}
			if scriptPrefix == "" || len(scriptPrefix) >= len(long) || configContext != settings || size > o.ChunkBytes {
				t.Fatalf("incorrect bounded context: script=%d config=%q bytes=%d", len(scriptPrefix), configContext, size)
			}
		}
		return emptyCompletion(t, req), nil
	}}
	got := semantic.Run(t.Context(), files, graph, nil, "snapshot", o, provider)
	if !reviewed || got.Completeness != report.Partial || len(got.Gaps) != 2 {
		t.Fatalf("expected bounded scope and two explicit gaps: %+v", got.Gaps)
	}
	for _, gap := range got.Gaps {
		switch gap.Code {
		case "skill_intent_context_limit":
			if gap.Path != script || gap.ByteStart < 1 || gap.ByteEnd != len(long) {
				t.Fatal(gap)
			}
		case "skill_intent_reference_unavailable":
			if gap.Path != skill || manifest[gap.ByteStart:gap.ByteEnd] != "`missing.toml`" {
				t.Fatal(gap)
			}
		default:
			t.Fatal(gap)
		}
	}
}

func TestStandaloneIntentKeepsArchiveReferencesInTheirNamespace(t *testing.T) {
	const skill = report.ObjectPathPrefix + "archive-a/skill.md"
	const local = report.ObjectPathPrefix + "archive-a/helper.py"
	const foreign = report.ObjectPathPrefix + "archive-b/helper.py"
	const nested = report.ObjectPathPrefix + "archive-a/nested/helper.py"
	files := []artifact.File{
		artifact.NewFile(skill, []byte("See `helper.py` and `nested/helper.py`."), false),
		artifact.NewFile(local, []byte("print('local')"), false),
		artifact.NewFile(foreign, []byte("print('foreign')"), false),
		artifact.NewFile(nested, []byte("print('nested')"), false),
		artifact.NewFile("helper.py", []byte("print('outside')"), false),
	}
	extraction := report.ExtractionReport{Skipped: []report.SkippedObject{{
		Role: report.DerivedRoleArchiveMember, ParentPath: "a.zip", ExtractorID: report.ExtractorZIP32, MemberName: "nested/SKILL.md",
	}}}
	for i, addr := range []struct{ archive, member string }{{"a.zip", "SKILL.md"}, {"a.zip", "helper.py"}, {"b.zip", "helper.py"}, {"a.zip", "nested/helper.py"}} {
		extraction.Objects = append(extraction.Objects, report.DerivedObject{
			Role: report.DerivedRoleArchiveMember, File: files[i].Metadata(), ParentPath: addr.archive, ExtractorID: report.ExtractorZIP32, MemberName: addr.member,
		})
	}
	graph := report.ComponentGraph{Components: []report.Component{{ID: "archive", Kind: report.ComponentSkill, Path: skill}}}
	var reviewed bool
	provider := provider{fn: func(_ context.Context, payload []byte) (review.Completion, error) {
		req := parseRequest(t, payload)
		if req.Mode == knowledge.ModeIntent {
			reviewed = true
			if len(req.Excerpts) != 2 || req.Excerpts[1].Path != local {
				t.Fatalf("unexpected archive intent inputs: %+v", req.Excerpts)
			}
		}
		return emptyCompletion(t, req), nil
	}}
	got := semantic.RunWithin(t.Context(), files, nil, graph, nil, "snapshot", options(), provider, extraction, nil)
	if !reviewed || got.Completeness != report.Complete {
		t.Fatalf("archive intent analysis incomplete: %+v", got.Gaps)
	}
}

func TestStandaloneIntentUsesMarkdownBodyAndBlockBoundaries(t *testing.T) {
	const skill = "SKILL.md"
	const script = "real.py"
	const excluded = "other.py"
	manifest := "\ufeff---\ndescription: '[YAML example](other.py)'\n---\n" +
		"[//]: # \"Hidden `other.py`\"\n\n" +
		"# Heading with a stray `\nSee [the helper](real.py) and a stray `.\n\n" +
		"![caption `other.py`](diagram.png \"title\") ![caption `other.py`][diagram]\n\n" +
		"[Skipped nested skill](nested/helper.py).\n"
	files := []artifact.File{
		artifact.NewFile(skill, []byte(manifest), false),
		artifact.NewFile(script, []byte("print('local')"), false),
		artifact.NewFile(excluded, []byte("print('example')"), false),
		artifact.NewFile("nested/helper.py", []byte("print('nested')"), false),
	}
	graph := report.ComponentGraph{Components: []report.Component{
		{ID: "parent", Kind: report.ComponentSkill, Path: skill},
		{ID: "nested", Kind: report.ComponentSkill, Path: "nested/SKILL.md"},
	}}
	var reviewed bool
	provider := provider{fn: func(_ context.Context, payload []byte) (review.Completion, error) {
		req := parseRequest(t, payload)
		if req.Mode == knowledge.ModeIntent && req.ScopeID == "parent" {
			reviewed = true
			if len(req.Excerpts) != 2 || req.Excerpts[1].Path != script {
				t.Fatalf("expected only the helper linked from the body: %+v", req.Excerpts)
			}
		}
		return emptyCompletion(t, req), nil
	}}
	got := semantic.Run(t.Context(), files, graph, nil, "snapshot", options(), provider)
	if !reviewed || len(got.Gaps) != 1 || got.Gaps[0].Path != "nested/SKILL.md" {
		t.Fatalf("parent and skipped nested skill were not kept separate: %+v", got.Gaps)
	}
}

func TestStandaloneIntentFallsBackWhenSerializedContextDoesNotFit(t *testing.T) {
	const skill = "SKILL.md"
	files := make([]artifact.File, 0, 7)
	var manifest strings.Builder
	for i := range 6 {
		name := fmt.Sprintf("scripts/%s%d.py", strings.Repeat("local-helper-", 6), i)
		fmt.Fprintf(&manifest, "See [the helper](%s).\n", name)
		files = append(files, artifact.NewFile(name, []byte("print('preview')\n"), false))
	}
	files = append(files, artifact.NewFile(skill, []byte(manifest.String()), false))
	graph := report.ComponentGraph{Components: []report.Component{{ID: "preview", Kind: report.ComponentSkill, Path: skill}}}
	o := options()
	o.ChunkBytes = 1024
	o.MaxRequestBytes = 2048
	var reviewed bool
	provider := provider{fn: func(_ context.Context, payload []byte) (review.Completion, error) {
		req := parseRequest(t, payload)
		if req.Mode == knowledge.ModeIntent {
			reviewed = true
			if len(req.Excerpts) != 1 || req.Excerpts[0].Path != skill || req.Excerpts[0].Text != manifest.String() {
				t.Fatalf("fallback lost the manifest: %+v", req.Excerpts)
			}
		}
		return emptyCompletion(t, req), nil
	}}
	got := semantic.Run(t.Context(), files, graph, nil, "snapshot", o, provider)
	if !reviewed || got.Completeness != report.Partial || len(got.Gaps) != 1 || got.Gaps[0].Code != "skill_intent_context_request_byte_limit" {
		t.Fatalf("context byte limit was not reported: %+v", got.Gaps)
	}
}
