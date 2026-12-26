package review

import "testing"

func TestDeclaredTaskLineDistinguishesCommentAndContinuation(t *testing.T) {
	for _, tc := range []struct {
		body string
		task int
	}{
		{"Read a book.\n  # Editorial note", 3},
		{"# No declared purpose", 0},
		{">- # No declared purpose", 0},
		{"Read a book\n  with illustrations.", 0},
		{"\"Read a book\n  # illustrated\"", 0},
		{"\"# Read a book\"", 3},
	} {
		lines, _ := skillLines("---\nname: reader\ndescription: "+tc.body+"\n---\n", 0, nil)
		if got := declaredTaskLine(lines); got != tc.task {
			t.Fatalf("%q: task %d, want %d", tc.body, got, tc.task)
		}
		// Later windows omit the name field before the description.
		if got := declaredTaskLine(skillContext(lines)); got != max(0, tc.task-1) {
			t.Fatalf("%q: later window task %d", tc.body, got)
		}
	}
}
