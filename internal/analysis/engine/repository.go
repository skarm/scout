package engine

import (
	"context"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/harness"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/report"
)

// RepositoryPreparation belongs to exactly one scan target.
type RepositoryPreparation struct {
	Report *report.Repository
	cache  *document.RepositoryCache
	graph  *harness.RepositoryBuilder
	ctx    context.Context
}

func (e *Engine) PrepareRepository(ctx context.Context, scope string) *RepositoryPreparation {
	r := &report.Repository{Version: report.RepositoryVersion, Scope: scope, Entries: []report.RepositoryEntry{}}
	return &RepositoryPreparation{ctx: ctx, Report: r, cache: document.NewRepositoryCache(e.registry), graph: harness.NewRepositoryBuilder(ctx, r)}
}

func (p *RepositoryPreparation) Select(f artifact.File, names []string) []string {
	return p.graph.Add(p.cache.Document(p.ctx, f, ""), names)
}

func (run *execution) prepareGraph(files []artifact.File, expanded report.ExtractionReport) {
	inventory := run.snapshot.Metadata().Files
	if p := run.options.Repository; p != nil {
		members := map[string]string{}

		for _, o := range expanded.Objects {
			if o.Role == report.DerivedRoleArchiveMember {
				members[o.File.Path] = o.MemberName
			}
		}

		run.documents = make([]document.File, len(files))
		for i, f := range files {
			run.documents[i] = p.cache.Document(run.ctx, f, members[f.Metadata().Path])
		}

		run.graph = p.graph.Finish(inventory)

		return
	}

	docs := document.PrepareAllForHarness(run.ctx, files, run.engine.registry, run.options.Harness.Host, expanded)
	run.graph, run.documents, run.hookSources = harness.DiscoverWithHookSources(run.ctx, inventory, docs, expanded, run.options.Harness)
}
