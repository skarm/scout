package repostate_test

import (
	"testing"

	"github.com/skarm/scout/internal/repostate"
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
