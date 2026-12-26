package repostate_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/repostate"
	"github.com/skarm/scout/report"
)

func FuzzRepositoryRecord(f *testing.F) {
	f.Add([]byte(`{"schema":"scout.repository-state/v1"}`))
	f.Add([]byte(`{"project":"a","PROJECT":"b"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := repostate.Parse(data)
		if err == nil && (r.Schema != repostate.Schema || r.Digest == "" || r.Project == "") {
			t.Fatal("accepted invalid identity")
		}
	})
}

func TestRepositoryAdapterIdentityR12(t *testing.T) {
	var d report.Document
	d.Run.Targets = []report.TargetResult{{}}
	for _, adapter := range []string{report.RepositoryAdapter, "unrecognized"} {
		d.Run.Plan.Repository = &report.RepositoryPlan{Adapter: adapter, Scope: "full", Project: "fixture"}
		data, err := json.Marshal(repostate.Candidate(d))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := repostate.Parse(data); (err == nil) != (adapter == report.RepositoryAdapter) {
			t.Errorf("adapter %q: %v", adapter, err)
		}
	}
}

func TestRepositoryRecordRejectsMalformedDeclarationDigest(t *testing.T) {
	var d report.Document
	d.Run.Plan.Repository = &report.RepositoryPlan{Adapter: report.RepositoryAdapter, Scope: "full", Project: "fixture"}
	d.Run.Targets = []report.TargetResult{{}}
	a := &d.Run.Targets[0].Analysis
	a.Artifact.Files = []report.File{{Path: "tasks.json"}}
	a.Components.Components = []report.Component{{ID: "task", Path: "tasks.json"}}
	valid := strings.Repeat("a", 64)
	a.Repository = &report.Repository{Entries: []report.RepositoryEntry{{ID: "task", Key: valid}}}
	for _, fingerprint := range []string{valid, strings.ToUpper(valid), strings.Repeat("z", 64)} {
		a.Repository.Entries[0].Fingerprint = fingerprint
		data, err := json.Marshal(repostate.Candidate(d))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := repostate.Parse(data); (err == nil) != (fingerprint == valid) {
			t.Errorf("fingerprint %q: %v", fingerprint, err)
		}
	}
}

func TestApprovalBindsBothCurrentRecords(t *testing.T) {
	var d report.Document
	d.Run.Plan.Repository = &report.RepositoryPlan{Adapter: report.RepositoryAdapter, Scope: "full", Project: "fixture"}
	d.Run.Targets = []report.TargetResult{{}}
	d.Run.State = report.RunComplete
	d.Evaluation.Decision = report.Allow
	d.Evaluation.Reasons = []string{"policy_allowed"}
	candidate := repostate.Candidate(d)
	approved, err := candidate.Approve(candidate.Digest, candidate)
	if err != nil || !approved.Approved || approved.Digest == candidate.Digest {
		t.Fatalf("unchanged candidate should produce a distinct approval: %v", err)
	}

	changed := candidate
	changed.Project = "other"
	if _, err := changed.Approve(candidate.Digest, candidate); err == nil {
		t.Error("approved a modified stored record")
	}
	if _, err := candidate.Approve(candidate.Digest, changed); err == nil {
		t.Error("approved despite a modified fresh record")
	}

	candidate.Digest = ""
	if _, err := candidate.Approve("", candidate); err == nil {
		t.Error("approved without a digest")
	}
}
