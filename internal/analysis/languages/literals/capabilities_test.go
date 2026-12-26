package literals_test

import (
	"strings"
	"testing"

	"github.com/skarm/scout/internal/analysis/languages/literals"
)

func TestInfrastructureFlagBoundaries(t *testing.T) {
	for _, tc := range []struct {
		argv []string
		want bool
	}{
		{[]string{"kubectl", "--context", "test", "apply", "-f", "--dry-run"}, true},
		{[]string{"kubectl", "apply", "--dry-run=client", "-f", "test.yaml"}, false},
		{[]string{"kubectl", "rollout", "restart", "deployment/demo"}, true},
		{[]string{"helm", "upgrade", "demo", "--description", "--help"}, true},
		{[]string{"helm", "upgrade", "demo", "--help"}, false},
		{[]string{"docker", "run", "--name", "test", "demo", "--help"}, true},
		{[]string{"docker", "run", "--help"}, false},
		{[]string{"terraform", "-chdir=tmp", "plan"}, false},
		{[]string{"terraform", "-chdir=tmp", "apply"}, true},
		{[]string{"echo", "kubectl", "apply"}, false},
	} {
		if got := literals.InfrastructureMutation(tc.argv); got != tc.want {
			t.Errorf("%q mutation=%t, want %t", tc.argv, got, tc.want)
		}
	}
}

func TestProviderLiteralBoundaries(t *testing.T) {
	synthetic := "ghp_" + strings.Repeat("abcdef012345", 3)
	for input, want := range map[string]bool{
		"(" + synthetic + ")": true, "a" + synthetic: false, synthetic + "_": false,
		"ghp_" + strings.Repeat("x", 36): false,
	} {
		if literals.HasProviderToken(input) != want {
			t.Errorf("unexpected classification for synthetic input of length %d", len(input))
		}
	}
}
