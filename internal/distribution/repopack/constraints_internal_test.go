package repopack

import (
	"strings"
	"testing"

	"github.com/skarm/scout/report"
)

func TestExceptionRequiresCanonicalSnapshot(t *testing.T) {
	p := Pack{
		Published: 1, Expires: 100, Indicators: []Indicator{{ID: "rule"}},
		Exceptions: []Exception{{
			ID: "approval", Rule: "rule", Project: "project", Path: "file.txt",
			Scope: report.RepositoryScopeFull, Reason: "reviewed", Expires: 99,
		}},
	}
	for _, tc := range []struct {
		digest string
		valid  bool
	}{
		{strings.Repeat("af", 32), true},
		{strings.Repeat("AF", 32), false},
		{strings.Repeat("af", 31), false},
		{strings.Repeat("ag", 32), false},
	} {
		p.Exceptions[0].Snapshot = tc.digest
		if p.validConstraints(50) != tc.valid {
			t.Errorf("unexpected validity for %q", tc.digest)
		}
	}
}
