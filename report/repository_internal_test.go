package report

import (
	"strings"
	"testing"
)

func repositoryAnalysis() Analysis {
	hash := strings.Repeat("a", 64)
	src := &SourceRef{Path: "AGENTS.md", SHA256: hash, SpanSHA256: hash, ByteEnd: 1}
	dst := &SourceRef{Path: "task.sh", SHA256: hash, SpanSHA256: hash, ByteEnd: 1}
	a := Analysis{Repository: &Repository{Scope: "full", Enumerated: true, IndexSHA256: hash, Targets: 1, Entries: []RepositoryEntry{
		{ID: "entry", Key: hash, Fingerprint: hash, Event: "model_request", Condition: "potential_context"},
	}}}
	a.Inspection.Repository = &RepositoryPlan{Scope: "full"}
	for _, s := range []*SourceRef{src, dst} {
		a.Artifact.Files = append(a.Artifact.Files, File{Path: s.Path, SHA256: hash, Size: 1})
	}
	a.Components.Components = []Component{
		{ID: "entry", Kind: "instruction", Path: src.Path, Source: src, Activation: "potential_context"},
		{ID: "file", Kind: "local_file", Path: dst.Path, Source: dst},
	}
	a.Components.Edges = []ComponentEdge{{ID: "link", From: "entry", To: "file", Source: src, Relation: "model_instruction", Basis: "explicit_request", Confidence: "literal", Activation: "potential_context"}}
	a.Components.References = []ComponentReference{{ID: "link", ComponentID: "entry", TargetID: "file", Kind: "model_instruction", Source: src, Status: ReferenceResolved}}
	a.Validation.Tasks = []AnalysisTask{
		{Kind: "repository_inventory", Version: RepositoryVersion, Required: true, InputSHA256: hash},
		{Kind: "repository_correlation", Version: RepositoryVersion, Required: true},
		{Kind: "static_declaration", Version: RepositoryVersion, ComponentID: "entry", Required: true, Path: src.Path, InputSHA256: hash},
		{Kind: "reference_resolution", Version: "1", ComponentID: "entry", ReferenceID: "link", Path: src.Path, Required: true, InputSHA256: hash},
	}
	return a
}

func TestRepositoryGraphRequiresBoundEvidence(t *testing.T) {
	if err := validateRepositoryGraph(repositoryAnalysis()); err != nil {
		t.Fatal(err)
	}
	for reason, alter := range map[string]func(*Analysis){
		"incomplete repository inventory":    func(a *Analysis) { a.Repository.Enumerated = false },
		"invalid repository component":       func(a *Analysis) { a.Components.Components[0].Source = nil },
		"missing repository coverage":        func(a *Analysis) { a.Validation.Tasks = a.Validation.Tasks[1:] },
		"invalid static declaration":         func(a *Analysis) { a.Repository.Entries[0].Gap = "unknown" },
		"inconsistent inventory task":        func(a *Analysis) { a.Validation.Tasks[0].InputSHA256 = "other" },
		"inconsistent static declaration":    func(a *Analysis) { a.Repository.Entries[0].Condition = "changed" },
		"missing repository resolution task": func(a *Analysis) { a.Validation.Tasks = a.Validation.Tasks[:3] },
		"unbound repository resolution task": func(a *Analysis) { a.Validation.Tasks[3].Path = "other" },
		"unreferenced repository file node": func(a *Analysis) {
			a.Validation.Tasks = a.Validation.Tasks[:3]
			a.Components.Edges = nil
			a.Components.References = nil
		},
		"invalid repository edge":       func(a *Analysis) { a.Components.Edges[0].Confidence = "" },
		"edge and reference mismatch":   func(a *Analysis) { a.Components.Edges = nil },
		"unverified local dependency":   func(a *Analysis) { a.Components.References[0].Status = ReferenceUnresolved },
		"inconsistent repository graph": func(a *Analysis) { a.Repository.Targets = 2 },
		"unbound repository policy":     func(a *Analysis) { a.Repository.Matches = []RepositoryMatch{{ID: "example"}} },
		"invalid policy identity":       func(a *Analysis) { a.Inspection.Repository.Pack = "invalid" },
	} {
		t.Run(reason, func(t *testing.T) {
			a := repositoryAnalysis()
			alter(&a)
			if err := validateRepositoryGraph(a); err == nil || err.Error() != reason {
				t.Fatalf("expected %q, got %v", reason, err)
			}
		})
	}
}

func TestRepositorySummaryBoundsAndEscaping(t *testing.T) {
	a := repositoryAnalysis()
	r := a.Repository
	a.Components.Components[1].Path = "task`[link](path).sh"
	e := &r.Entries[0]
	e.Signals = []string{"linux"}
	e.Scopes = []string{"project"}
	e.Order = "sequence"
	e.External = true
	e.Gap = "unknown"
	r.Entries = append(r.Entries, make([]RepositoryEntry, 64)...)
	for range 33 {
		r.Groups = append(r.Groups, RepositoryGroup{TargetID: "file", Sources: make([]string, 9)})
	}
	a.Inspection.Repository.Pack = "test"
	r.Matches = []RepositoryMatch{{ID: "sample", ExceptionID: "reviewed", ExceptionUntil: 123}}
	r.Previous = "approved"
	r.Changes = &RepositoryDelta{Files: make([]string, 65), Changes: []RepositoryChange{{Kind: "target_changed"}}}
	var b strings.Builder
	writeRepository(&b, a, nil, true)
	for _, part := range []string{"``task`[link](path).sh``", "1 more shared targets", " +1", "1 additional declarations", "1 additional changes", "order `sequence`", "inherits `project`", "gap `unknown`", "external runtime", "Signed policy", "Scoped exception", "target_changed"} {
		if !strings.Contains(b.String(), part) {
			t.Errorf("missing %q", part)
		}
	}
}

func TestRepositoryVersionValidation(t *testing.T) {
	plan := &RepositoryPlan{Version: RepositoryVersion, Adapter: RepositoryAdapter, Scope: "full"}
	run := Run{Plan: InspectionPlan{Repository: plan}, Targets: []TargetResult{{State: RunIncomplete}}}
	if err := validateRepository(run); err != nil {
		t.Fatal(err)
	}
	plan.Adapter = ""
	if validateRepository(run) == nil {
		t.Fatal("missing adapter accepted on incomplete run")
	}
	plan.Adapter = RepositoryAdapter
	a := &run.Targets[0].Analysis
	a.Inspection.Repository = plan
	a.Repository = &Repository{Scope: plan.Scope, Version: plan.Version, Changes: &RepositoryDelta{Version: "unknown"}}
	if validateRepository(run) == nil {
		t.Fatal("unknown saved-state delta accepted")
	}
	a.Repository.Changes.Version = RepositoryDeltaVersion
	run.Operation = CompareOperation
	run.Comparison = &UpdateDelta{AlgorithmVersion: RepositoryDeltaVersion, Repository: &RepositoryDelta{Version: RepositoryDeltaVersion}}
	if err := validateRepository(run); err != nil {
		t.Fatal(err)
	}
	const legacy = "repository-delta/v1"
	a.Repository.Changes.Version = legacy
	run.Comparison.AlgorithmVersion = legacy
	run.Comparison.Repository.Version = legacy
	if err := validateRepository(run); err != nil {
		t.Fatal(err)
	}
	run.Comparison.Repository.Version = RepositoryDeltaVersion
	if validateRepository(run) == nil {
		t.Fatal("mixed repository versions accepted")
	}
	run.Comparison.AlgorithmVersion = "unknown"
	if validateRepository(run) == nil {
		t.Fatal("unknown comparison algorithm accepted")
	}
	run.Comparison.AlgorithmVersion = RepositoryDeltaVersion
	run.Comparison.Repository.Version = ""
	if validateRepository(run) == nil {
		t.Fatal("missing comparison version accepted")
	}
}

func TestRepositoryGraphRequiresCanonicalDigests(t *testing.T) {
	valid := strings.Repeat("0123456789abcdef", 4)
	for field, change := range map[string]func(*Analysis, string){
		"index": func(a *Analysis, s string) {
			a.Repository.IndexSHA256 = s
			a.Validation.Tasks[0].InputSHA256 = s
		},
		"source": func(a *Analysis, s string) {
			a.Artifact.Files[0].SHA256 = s
			a.Components.Components[0].Source.SHA256 = s
			a.Validation.Tasks[2].InputSHA256 = s
			a.Validation.Tasks[3].InputSHA256 = s
		},
		"span":        func(a *Analysis, s string) { a.Components.Components[0].Source.SpanSHA256 = s },
		"key":         func(a *Analysis, s string) { a.Repository.Entries[0].Key = s },
		"fingerprint": func(a *Analysis, s string) { a.Repository.Entries[0].Fingerprint = s },
		"domain":      func(a *Analysis, s string) { a.Repository.Entries[0].DomainSHA256 = s },
		"pack":        func(a *Analysis, s string) { a.Inspection.Repository.Pack = s },
		"pack key":    func(a *Analysis, s string) { a.Inspection.Repository.KeySHA256 = s },
	} {
		t.Run(field, func(t *testing.T) {
			a := repositoryAnalysis()
			p := a.Inspection.Repository
			p.Pack, p.KeySHA256, p.Publisher, p.PackVersion, p.PackExpires = valid, valid, "example", 1, 1
			change(&a, valid)
			if err := validateRepositoryGraph(a); err != nil {
				t.Fatal(err)
			}
			for _, invalid := range []string{strings.ToUpper(valid), strings.Repeat("z", 64), valid[:63]} {
				change(&a, invalid)
				if validateRepositoryGraph(a) == nil {
					t.Errorf("accepted invalid %s digest %q", field, invalid)
				}
			}
		})
	}
}

func TestRepositoryGraphCountsOnlyLocalFileTargets(t *testing.T) {
	a := repositoryAnalysis()
	a.Repository.Entries = nil
	a.Repository.Targets++
	a.Validation.Tasks = append(a.Validation.Tasks[:2], a.Validation.Tasks[3:]...)
	if validateRepositoryGraph(a) == nil {
		t.Fatal("accepted a declaration counted as an extra file target")
	}
}

func TestSnapshotRelatedTargetHasSameBase(t *testing.T) {
	item := run{Results: new(repositorySARIF(repositoryAnalysis()))}
	applySnapshotURIBase(&item, t.TempDir(), "directory")
	result := (*item.Results)[0]
	for _, loc := range []location{result.Locations[0], result.RelatedLocations[0]} {
		if loc.PhysicalLocation.ArtifactLocation.URIBaseID != snapshotURIBaseID {
			t.Errorf("missing root for %+v", loc)
		}
	}
}

func TestRepositoryPlanProjectIdentity(t *testing.T) {
	for _, project := range []string{"", strings.Repeat("x", MaxRepositoryProjectBytes), strings.Repeat("x", MaxRepositoryProjectBytes+1), "\xff"} {
		var run Run
		run.Plan.Repository = &RepositoryPlan{Adapter: RepositoryAdapter, Version: RepositoryVersion, Scope: RepositoryScopeFull, Project: project}
		valid := project == "" || len(project) == MaxRepositoryProjectBytes
		if err := validateRepository(run); (err == nil) != valid {
			t.Errorf("project %q: %v, want valid=%t", project, err, valid)
		}
	}
}
