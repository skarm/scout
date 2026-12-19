package report_test

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/skarm/scout/baseline"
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

func TestRegressionFindingOrder(t *testing.T) {
	gateopts := policy.Options{FailAt: report.High}
	a := report.Analysis{Profile: "standard", EngineVersion: "1", Coverage: report.Coverage{Completeness: report.Complete}, Findings: []report.Finding{{ID: "1", RuleID: "r", Severity: report.High, ContextSignals: []string{"source", "sink"}}}}
	r, e := report.SealRun(report.Run{Operation: report.ScanOperation, State: report.RunComplete, Targets: []report.TargetResult{{ID: "one", State: report.RunComplete, Analysis: a}}})
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	approvals, e := baseline.Create(a, "reviewed", now.Add(time.Hour), true)
	if e != nil {
		t.Fatal(e)
	}
	gateopts.Approvals = &approvals
	gate, e := policy.New(gateopts)
	if e != nil {
		t.Fatal(e)
	}
	before := gate.Evaluate(r, now)
	r.Targets[0].Analysis.Findings[0].ContextSignals = []string{"sink", "source"}
	if e := report.ValidateSealedRun(r); e != nil {
		t.Fatal(e)
	}
	after := gate.Evaluate(r, now)
	if before.Decision != report.Allow || len(before.Suppressed) != 1 {
		t.Fatal("invalid initial approval")
	}
	if before.RunDigest == after.RunDigest && before.PolicyDigest == after.PolicyDigest && (before.Decision != after.Decision || len(before.Suppressed) != len(after.Suppressed)) {
		t.Errorf("same run and policy digests but decision %s -> %s, suppressions %d -> %d", before.Decision, after.Decision, len(before.Suppressed), len(after.Suppressed))
	}
}

func TestFingerprintKeepsTraceOrderAndEvidence(t *testing.T) {
	a := report.Analysis{}
	f := report.Finding{ContextSignals: []string{"a", "b"}, Trace: []report.TraceStep{{Role: "source"}, {Role: "sink"}}}
	original := baseline.Fingerprint(a, f)
	f.ContextSignals[1] = "c"
	if baseline.Fingerprint(a, f) == original {
		t.Fatal("changed signal reused approval")
	}
	f.ContextSignals[1] = "b"
	f.Trace[0], f.Trace[1] = f.Trace[1], f.Trace[0]
	if baseline.Fingerprint(a, f) == original {
		t.Fatal("reversed trace reused approval")
	}
}
