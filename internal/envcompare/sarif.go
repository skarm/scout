package envcompare

import (
	"io"

	"github.com/skarm/scout/report"
)

func (r Comparison) writeSARIF(w io.Writer) error {
	roots := make([]report.SnapshotSARIFRoot, 0, len(r.Roots))
	omitted := make(map[string]int)

	for _, root := range r.Roots {
		if root.OmittedChanges > 0 {
			omitted[root.ID] = root.OmittedChanges
		}

		roots = append(roots, report.SnapshotSARIFRoot{
			ID: root.ID, Change: root.Change, BeforePath: root.BeforePath, AfterPath: root.AfterPath,
			Document: root.Report,
		})
	}

	properties := map[string]any{
		"schema": r.Schema, "before_sha256": r.Before, "after_sha256": r.After,
		"decision": r.Decision, "exit_code": r.Code, "relationships": r.Relationships,
		"previous_environment": r.PreviousEnvironment, "environment": r.Environment,
	}
	if len(omitted) != 0 {
		properties["omitted_changes_by_root"] = omitted
	}

	return report.WriteSnapshotComparisonSARIF(w, roots, properties)
}
