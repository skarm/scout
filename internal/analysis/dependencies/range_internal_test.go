package dependencies

import "testing"

func TestNPMRangeMembership(t *testing.T) {
	for _, tc := range []struct {
		spec, v string
		want    bool
	}{
		{"1.x >=1.0.0-beta.0", "1.0.0-beta.1", false},
		{"1.x >=1.0.0-beta.0", "1.0.0", true},
		{">1.x >=2.0.0-beta.0", "2.0.0-beta.1", false},
		{">1.x >=2.0.0-beta.0", "2.0.0", true},
		{"1.2 >=1.2.0-beta.0", "1.2.0-beta.1", false},
		{"1.2 >=1.2.0-beta.0", "1.2.0", true},
		{">1.2 >=1.3.0-beta.0", "1.3.0-beta.1", false},
		{">1.2 >=1.3.0-beta.0", "1.3.0", true},
		{"1.x >=1.1.0-beta.0", "1.1.0-beta.1", true},
		{"<2 >=2.0.0-beta.1", "2.0.0-beta.2", false},
		{"^24", "24.7.3", true},
		{"^0.2.1", "0.3.0", false},
		{"~1.2", "1.3.0", false},
		{"1.x || >=2.4 <3", "2.7.5", true},
		{"1.2 - 2.4", "2.4.18", true},
		{"^1.0.0", "1.1.0-beta.2", false},
		{">=1.1.0-beta.1 <2", "1.1.0-beta.2", true},
	} {
		if got, ok := npmRange(tc.spec, tc.v); !ok || got != tc.want {
			t.Errorf("%v got %v known %v", tc, got, ok)
		}
	}
}
