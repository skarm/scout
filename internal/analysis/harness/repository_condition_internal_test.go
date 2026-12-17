package harness

import "testing"

func FuzzRepositoryCondition(f *testing.F) {
	f.Add("github.ref == 'refs/heads/main' && success()")
	f.Add("${{ unknown() }}")
	f.Add("always()")
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 1<<16 {
			t.Skip()
		}
		if supportedCondition(raw) && supportedCondition(raw+" && unknown()") {
			t.Fatal("unrecognized expression accepted")
		}
	})
}

func TestRepositoryConditionBoundaries(t *testing.T) {
	for condition, valid := range map[string]bool{
		"${{ github.ref != 'main' && success() }}": true,
		"${{ true": false, "": false, "unknown.name == 'a'": false, "github.actor == actor": false,
	} {
		if supportedCondition(condition) != valid {
			t.Errorf("condition %q", condition)
		}
	}
}
