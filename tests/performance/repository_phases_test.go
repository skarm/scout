package scout_test

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/skarm/scout"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/harness"
	"github.com/skarm/scout/internal/analysis/update"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/capture/ingest"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"
)

// Use one immutable inert corpus for phase measurements. Capture includes
// enumeration, metadata, read and snapshot hashing. No native rules run here.
func BenchmarkRepositoryPhases(b *testing.B) {
	root := b.TempDir()
	dir := filepath.Join(root, ".cursor", "rules")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		b.Fatal(err)
	}
	for i := range 64 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("rule%d.mdc", i)), []byte("Run sh ./check.sh\n"), 0o600); err != nil {
			b.Fatal(err)
		}
	}
	handler := filepath.Join(root, "check.sh")
	if err := os.WriteFile(handler, []byte("# before\n"), 0o600); err != nil {
		b.Fatal(err)
	}
	ctx := b.Context()
	capture := func() artifact.Snapshot {
		s, err := ingest.ReadRepository(ctx, root, report.DefaultCaptureLimits(), &report.Repository{Scope: "full"}, func(artifact.File, []string) []string { return nil })
		if err != nil {
			b.Fatal(err)
		}
		return s
	}
	snap := capture()
	files, inventory := snap.Files(), snap.Metadata().Files
	var count int64
	for _, f := range inventory {
		count += f.Size
	}
	prepare := func() []document.File {
		c := document.NewRepositoryCache(parse.Defaults())
		docs := make([]document.File, len(files))
		for i, f := range files {
			docs[i] = c.Document(ctx, f, "")
		}
		return docs
	}
	docs := prepare()
	graph := func() report.ComponentGraph {
		builder := harness.NewRepositoryBuilder(ctx, &report.Repository{})
		for _, d := range docs {
			builder.Add(d, nil)
		}
		return builder.Finish(inventory)
	}
	g := graph()
	if len(g.Edges) != 64 {
		b.Fatal("unexpected graph")
	}
	b.Run("capture", func(b *testing.B) {
		b.SetBytes(count)
		for b.Loop() {
			capture()
		}
	})
	b.Run("prepare", func(b *testing.B) {
		for b.Loop() {
			prepare()
		}
	})
	b.Run("graph", func(b *testing.B) {
		for b.Loop() {
			graph()
		}
	})
	b.Run("correlation", func(b *testing.B) {
		for b.Loop() {
			report.SharedRepositoryTargets(g)
		}
	})
	opts := scout.DefaultOptions()
	opts.Profile = scout.Custom
	opts.Checks = &scout.Checks{}
	s, err := scout.New(ctx, opts)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	target, err := scout.RepositoryPath(root, scout.RepositoryOptions{Scope: "activation"})
	if err != nil {
		b.Fatal(err)
	}
	scan := func() report.Run {
		run, err := s.Scan(ctx, target)
		if err != nil {
			b.Fatal(err)
		}
		return run
	}
	old := update.IndexRepository(scan().Targets[0].Analysis)
	if err = os.WriteFile(handler, []byte("# after\n"), 0o600); err != nil {
		b.Fatal(err)
	}
	run := scan()
	next := update.IndexRepository(run.Targets[0].Analysis)
	b.Run("compare", func(b *testing.B) {
		for b.Loop() {
			if len(update.RepositoryChanges(old, next).Changes) != 64 {
				b.Fatal("delta")
			}
		}
	})
	b.Run("fresh", func(b *testing.B) {
		for b.Loop() {
			scan()
		}
	})
	gate, err := policy.New(policy.Options{Scope: policy.SelectedScope, FailAt: report.High})
	if err != nil {
		b.Fatal(err)
	}
	prepared, err := report.Prepare(report.NewDocument(run, gate.Evaluate(run, time.Now())))
	if err != nil {
		b.Fatal(err)
	}
	b.Run("render", func(b *testing.B) {
		for b.Loop() {
			if err := prepared.Write(io.Discard, report.Markdown); err != nil {
				b.Fatal(err)
			}
		}
	})
}
