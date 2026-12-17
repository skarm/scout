package repostate_test

import (
	"encoding/json"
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
