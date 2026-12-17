package harness_test

import (
	"io/fs"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/harness"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/report"
)

func FuzzRepositoryPathAndTasks(f *testing.F) {
	f.Add(`{"tasks":[{"label":"A","dependsOn":"A"}]}`)
	f.Add(`{"tasks":[{"command":"sh ../demo.sh","runOptions":{"runOn":"folderOpen"}}]}`)
	f.Add("on: push\njobs:\n  test:\n    steps:\n      - if: false\n        run: sh ./a.sh\n")
	f.Add("// jsonc\n{\"tasks\":[{\"command\":\"sh ./a.sh\",},]}")
	f.Add("github.ref == 'refs/heads/main' && success()")
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 1<<16 {
			t.Skip()
		}
		for _, path := range []string{"inner/.vscode/tasks.json", ".github/workflows/test.yml"} {
			fuzzRepositoryDocument(t, path, raw)
		}
	})
}

func fuzzRepositoryDocument(t *testing.T, path, raw string) {
	t.Helper()
	a := artifact.NewFile(path, []byte(raw), false)
	r := &report.Repository{}
	b := harness.NewRepositoryBuilder(t.Context(), r)
	cache := document.NewRepositoryCache(parse.Defaults())
	for _, p := range b.Add(cache.Document(t.Context(), a, ""), nil) {
		if !fs.ValidPath(p) {
			t.Fatal(p)
		}
	}
	g := b.Finish([]report.File{a.Metadata()})
	if len(g.Edges) > g.Limits.Edges || len(g.Components) > g.Limits.Components {
		t.Fatal("unbounded graph")
	}
}
