package osv

import (
	"testing"

	"github.com/skarm/scout/report"
)

func TestSnapshotRecordRespectsRemainingAffectedBudget(t *testing.T) {
	var record advisoryRecord
	for _, name := range []string{"first", "second"} {
		var item snapshotAffected
		item.Package.Ecosystem = report.EcosystemNPM
		item.Package.Name = name
		item.Versions = []string{"1.0.0"}
		record.Affected = append(record.Affected, item)
	}
	for _, remaining := range []int{1, 2} {
		db := snapshotEcosystem{packages: make(map[string][]snapshotMatch), complete: true}
		count := db.indexRecord(report.EcosystemNPM, record, remaining)
		if count != remaining || len(db.packages["first"]) != 1 ||
			len(db.packages["second"]) != remaining-1 || db.complete != (remaining == 2) {
			t.Fatalf("remaining=%d count=%d complete=%t packages=%v", remaining, count, db.complete, db.packages)
		}
	}
}
