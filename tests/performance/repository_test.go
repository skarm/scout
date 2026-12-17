package scout_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/skarm/scout"
)

func BenchmarkRepositorySelection(b *testing.B) {
	for _, count := range []int{100, 1000, 10000} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			root := b.TempDir()
			for i := range count {
				dir := filepath.Join(root, fmt.Sprintf("project%d", i%32))
				if err := os.MkdirAll(dir, 0o700); err != nil {
					b.Fatal(err)
				}
				name := fmt.Sprintf("file%d.txt", i)
				if i < 32 {
					name = "AGENTS.md"
				}
				if err := os.WriteFile(filepath.Join(dir, name), []byte("Hello\n"), 0o600); err != nil {
					b.Fatal(err)
				}
			}
			opts := scout.DefaultOptions()
			opts.Profile = scout.Custom
			opts.Checks = &scout.Checks{}
			opts.Limits.Capture.MaxEntries = 12000
			opts.Limits.MaxCaptureEntries = 12000
			s, err := scout.New(b.Context(), opts)
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			target, err := scout.RepositoryPath(root, scout.RepositoryOptions{Scope: "activation"})
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				run, err := s.Scan(b.Context(), target)
				if err != nil || run.Targets[0].Analysis.Repository.Outside != count-32 {
					b.Fatal(err)
				}
			}
		})
	}
}
