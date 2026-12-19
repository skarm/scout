package releasecheck

import (
	"os"
	"os/exec"
	"testing"
)

func TestBoundedBufferChildStreams(t *testing.T) {
	const child = "SCOUT_BOUNDED_OUTPUT_CHILD"
	if stream := os.Getenv(child); stream == "stdout" || stream == "stderr" {
		w := os.Stdout
		if stream == "stderr" {
			w = os.Stderr
		}
		if _, err := w.WriteString("abcde"); err != nil {
			os.Exit(1)
		}
		os.Exit(0) // The testing package must not add its own output.
	}

	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, stream := range []string{"stdout", "stderr"} {
		for _, tc := range []struct {
			name     string
			limit    int
			overflow bool
		}{
			{name: "exact", limit: 5},
			{name: "one_over", limit: 4, overflow: true},
		} {
			t.Run(stream+"/"+tc.name, func(t *testing.T) {
				buf := &boundedBuffer{limit: tc.limit}
				cmd := exec.CommandContext(t.Context(), binary, "-test.run=^TestBoundedBufferChildStreams$")
				cmd.Env = append(os.Environ(), child+"="+stream)
				if stream == "stdout" {
					cmd.Stdout = buf
				} else {
					cmd.Stderr = buf
				}
				err := cmd.Run()
				if buf.overflow != tc.overflow || buf.Len() > tc.limit {
					t.Fatalf("limit=%d, stored=%d, overflow=%t, want overflow=%t (run error: %v)", tc.limit, buf.Len(), buf.overflow, tc.overflow, err)
				}
				if !tc.overflow && (err != nil || string(buf.Bytes()) != "abcde") {
					t.Fatalf("exact-limit output=%q, run error=%v", buf.Bytes(), err)
				}
			})
		}
	}
}
