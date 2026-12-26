package configuration

import "testing"

func TestGlobalWritesReserveWholeRound(t *testing.T) {
	for _, left := range []int{4, 5} {
		s := script{ctx: t.Context(), left: left, mutations: map[string]bool{"global:JSON": true, "global:Array": true}}
		pending := map[string][]map[string]bool{
			"Array": {{"cwd": true}},
			"JSON":  {{"chdir": true}},
		}
		got := s.promoteWrites(pending)
		want := left == 5
		if got != want || s.mutations["cwd"] != want || s.mutations["chdir"] != want || s.left != left-4 {
			t.Fatalf("left=%d promoted=%v remaining=%d state=%v", left, got, s.left, s.mutations)
		}
	}
}
