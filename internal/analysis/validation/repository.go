package validation

import "github.com/skarm/scout/report"

func (l *Ledger) planRepository(r *report.Repository, g report.ComponentGraph) {
	record := func(task report.AnalysisTask, ok bool, reason string) {
		task.Version = report.RepositoryVersion
		task.Required = true

		status := report.OutcomeCompleted
		if !ok {
			status = report.OutcomeUnsupported
		}

		if id := l.add(task); id != "" {
			l.record(id, status, reason)
		}
	}
	record(report.AnalysisTask{Kind: report.TaskRepositoryInventory, InputSHA256: r.IndexSHA256}, r.Enumerated, "worktree_enumeration")
	record(report.AnalysisTask{Kind: report.TaskRepositoryCorrelation}, len(g.Issues) == 0, "static_graph")

	for i, x := range r.Entries {
		n := g.Components[i]

		reason := x.Gap
		if reason == "" {
			reason = "static_subset"
		}

		record(report.AnalysisTask{Kind: report.TaskStaticDeclaration, ComponentID: x.ID, Path: n.Path, InputSHA256: n.Source.SHA256}, x.Gap == "", reason)
	}
}
