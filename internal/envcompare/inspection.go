package envcompare

import (
	"errors"
	"fmt"

	"github.com/skarm/scout/internal/capture/envsnapshot"
	"github.com/skarm/scout/report"
)

// CheckInspection binds the ordered targets of an environment scan to its
// captured roots. Callers still verify the report's own seal separately.
func CheckInspection(snapshot envsnapshot.Snapshot, doc report.Document) error {
	if doc.Operation != report.ScanOperation || doc.Run.Environment == nil {
		return errors.New("inspection does not describe the selected environment")
	}

	return checkRootTargets(doc.Run.Targets, snapshot.Roots...)
}

func checkRootRun(run report.Run, before, after envsnapshot.Root) error {
	if before.ID == "" {
		return checkRootTargets(run.Targets, after)
	}

	if after.ID == "" {
		return checkRootTargets(run.Targets, before)
	}

	return checkRootTargets(run.Targets, before, after)
}

func checkRootTargets(targets []report.TargetResult, roots ...envsnapshot.Root) error {
	if len(targets) != len(roots) {
		return errors.New("inspection does not describe the selected environment roots")
	}

	for i, root := range roots {
		if !matchesRoot(targets[i].Analysis.Artifact, root) {
			return fmt.Errorf("inspection does not match captured files for root %q", root.ID)
		}
	}

	return nil
}

// A partial inspection may lack files, but every file it says it captured
// must correspond to the stored bytes in its target's root.
func matchesRoot(inventory report.Artifact, root envsnapshot.Root) bool {
	kind := "file"
	if root.Directory {
		kind = "directory"
	}

	if inventory.SourceKind != "" && inventory.SourceKind != kind {
		return false
	}

	files := make(map[string]envsnapshot.Entry, len(root.Entries))
	for _, entry := range root.Entries {
		if !entry.Directory {
			files[entry.Path] = entry
		}
	}

	for _, file := range inventory.Files {
		if file.Status != report.CaptureCaptured {
			continue
		}

		entry, ok := files[file.Path]
		if !ok || file.SHA256 != entry.SHA256 || file.Size != int64(len(entry.Data)) || file.Executable != (entry.Executable != 0) {
			return false
		}

		delete(files, file.Path)
	}

	return !inventory.InventoryComplete || len(files) == 0
}
