package report_test

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"
)

func TestRegressionRoundTripEvaluate(t *testing.T) {
	gate, err := policy.New(policy.Options{FailAt: report.High})
	if err != nil {
		t.Fatal(err)
	}
	run, err := report.SealRun(report.Run{Operation: report.ScanOperation, State: report.RunComplete, Targets: []report.TargetResult{{ID: "one", State: report.RunComplete, Analysis: report.Analysis{Coverage: report.Coverage{Completeness: report.Complete}}}}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	before := gate.Evaluate(run, now)
	var out bytes.Buffer
	if e := report.Write(&out, report.JSON, report.NewDocument(run, before)); e != nil {
		t.Fatal(e)
	}
	var doc report.Document
	if e := json.Unmarshal(out.Bytes(), &doc); e != nil {
		t.Fatal(e)
	}
	if e := doc.Validate(); e != nil {
		t.Fatal(e)
	}
	after := gate.Evaluate(doc.Run, now)
	_, e := policy.Compare(doc.Run, gate, gate, now)
	prep, e2 := report.Prepare(doc)
	if e2 != nil {
		t.Fatal(e2)
	}
	if gate.Evaluate(prep.Snapshot().Run, now).Decision != before.Decision {
		t.Fatal("prepared snapshot changed the result")
	}
	if after.Decision != before.Decision || e != nil {
		t.Errorf("after Validate: %s -> %s, reasons=%v, Compare error=%v", before.Decision, after.Decision, after.Reasons, e)
	}
}
