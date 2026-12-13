package scout_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.yaml.in/yaml/v4"

	"github.com/skarm/scout/baseline"
	"github.com/skarm/scout/internal/commands/cli"
	"github.com/skarm/scout/report"
)

const (
	previousVersion        = "v0.11.0"
	previousSnapshotDigest = "97ac9d9988ee7a54c95d8c763e184c7e1b6dd4ace22dca5a7ff65704fb78fc1a"
	previousRunDigest      = "sha256:261f998f242e7dd97ac79f4c9e6d196c14ff90cf7cb1df0fcaddc2ee1744c53a"
)

func TestPreviousReleaseArtifacts(t *testing.T) {
	data := previousCheckpoint(t)
	var checkpoint struct {
		Inspection report.Document `json:"inspection"`
	}
	if err := json.Unmarshal(data, &checkpoint); err != nil {
		t.Fatal(err)
	}

	if len(checkpoint.Inspection.Run.Targets) != 1 {
		t.Fatalf("historical report has %d targets", len(checkpoint.Inspection.Run.Targets))
	}

	t.Run("report", func(t *testing.T) {
		checkPreviousReport(t, checkpoint.Inspection)
	})
	t.Run("baseline", func(t *testing.T) {
		checkPreviousBaseline(t, checkpoint.Inspection.Run.Targets[0].Analysis)
	})
	t.Run("snapshot", func(t *testing.T) {
		checkPreviousSnapshot(t, data)
	})
}

func previousCheckpoint(t *testing.T) []byte {
	t.Helper()
	file, err := os.Open(filepath.Join("testdata", previousVersion, "checkpoint.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer compressed.Close()
	data, err := io.ReadAll(compressed)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func checkPreviousReport(t *testing.T, document report.Document) {
	t.Helper()
	prepared, err := report.Prepare(document)
	if err != nil {
		t.Fatal(err)
	}
	if !prepared.Valid() || prepared.State() != report.RunComplete || prepared.Decision() != report.Allow || prepared.Operation() != report.ScanOperation {
		t.Fatalf("historical report state=%q decision=%q operation=%q", prepared.State(), prepared.Decision(), prepared.Operation())
	}
	var output bytes.Buffer
	if err := prepared.Write(&output, report.JSON); err != nil {
		t.Fatal(err)
	}
	var rendered report.Document
	if err := json.Unmarshal(output.Bytes(), &rendered); err != nil {
		t.Fatal(err)
	}
	if rendered.Schema != "scout.report/v1" || rendered.Run.Digest != previousRunDigest || rendered.Run.Engine.Version != previousVersion {
		t.Fatalf("historical JSON schema=%q digest=%q version=%q", rendered.Schema, rendered.Run.Digest, rendered.Run.Engine.Version)
	}
	if err := rendered.Validate(); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := prepared.Write(&output, report.SARIF); err != nil {
		t.Fatal(err)
	}
	var sarif struct {
		Version    string `json:"version"`
		Properties struct {
			Digest string `json:"runDigest"`
		} `json:"properties"`
		Runs []struct {
			Results []struct {
				RuleID     string `json:"ruleId"`
				Properties struct{ Evidence report.Evidence }
				Locations  []struct {
					Physical struct {
						Artifact struct{ URI string } `json:"artifactLocation"`
						Region   struct {
							ByteOffset, ByteLength                     *int
							StartLine, StartColumn, EndLine, EndColumn int
						}
					} `json:"physicalLocation"`
				}
			}
		}
	}
	if err := json.Unmarshal(output.Bytes(), &sarif); err != nil {
		t.Fatal(err)
	}
	if sarif.Version != "2.1.0" || sarif.Properties.Digest != previousRunDigest || len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) != 2 {
		t.Fatalf("historical SARIF version=%q digest=%q runs=%d", sarif.Version, sarif.Properties.Digest, len(sarif.Runs))
	}
	rules := map[string]bool{"NV-P1": true, "PI001": true}
	for _, result := range sarif.Runs[0].Results {
		if !rules[result.RuleID] || len(result.Locations) != 1 {
			t.Fatalf("unexpected historical SARIF result rule=%q locations=%d", result.RuleID, len(result.Locations))
		}
		delete(rules, result.RuleID)
		const spanSHA256 = "2847bd141d1ca1b6d8f0f4badfde24547b96cbfa7c11f6fc6c2bedd05f057e52"
		if result.Properties.Evidence.SpanSHA256 != spanSHA256 {
			t.Fatalf("historical SARIF span hash for %s changed", result.RuleID)
		}
		location := result.Locations[0].Physical
		r := location.Region
		if location.Artifact.URI != "note.txt" || r.ByteOffset != nil || r.ByteLength != nil || r.StartLine != 1 || r.StartColumn != 1 || r.EndLine != 1 || r.EndColumn != 33 {
			t.Fatalf("historical SARIF location changed: %+v", location)
		}
	}
}

func checkPreviousBaseline(t *testing.T, analysis report.Analysis) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", previousVersion, "baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	approved, err := baseline.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if approved.Version != 1 || approved.EngineVersion != previousVersion || len(approved.Entries) != 2 || len(analysis.Findings) != 2 {
		t.Fatalf("historical baseline version=%d engine=%q entries=%d findings=%d", approved.Version, approved.EngineVersion, len(approved.Entries), len(analysis.Findings))
	}
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	result, active, err := baseline.Apply(analysis, approved, now, false)
	if err != nil || result.Status != "applied" || len(active) != 0 || len(result.Suppressed) != 2 {
		t.Fatalf("historical baseline status=%q active=%d suppressed=%d err=%v", result.Status, len(active), len(result.Suppressed), err)
	}
	analysis.EngineVersion = "v1.0.0"
	result, active, err = baseline.Apply(analysis, approved, now, false)
	if err != nil || result.Status != "identity_mismatch" || len(active) != 2 || len(result.Suppressed) != 0 {
		t.Fatalf("mismatched baseline status=%q active=%d suppressed=%d err=%v", result.Status, len(active), len(result.Suppressed), err)
	}
}

func checkPreviousSnapshot(t *testing.T, data []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "previous.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "yaml"} {
		t.Run(format, func(t *testing.T) {
			var out, stderr bytes.Buffer
			if code := cli.Run(t.Context(), []string{"snapshot", "inspect", "--snapshot", path, "--format", format}, &out, &stderr); code != 0 {
				t.Fatalf("open historical checkpoint: code=%d stderr=%s", code, &stderr)
			}
			var got struct {
				Schema   string          `json:"schema" yaml:"schema"`
				Digest   string          `json:"content_sha256" yaml:"content_sha256"`
				State    report.State    `json:"inspection_state" yaml:"inspection_state"`
				Decision report.Decision `json:"historical_decision" yaml:"historical_decision"`
				Roots    []struct {
					ID    string `json:"id" yaml:"id"`
					Files int    `json:"files" yaml:"files"`
					Bytes int    `json:"bytes" yaml:"bytes"`
				} `json:"roots" yaml:"roots"`
			}
			decode := json.Unmarshal
			if format == "yaml" {
				decode = yaml.Unmarshal
			}
			if err := decode(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Schema != "scout.environment-checkpoint-summary/v1" || got.Digest != previousSnapshotDigest || got.State != report.RunComplete || got.Decision != report.Allow || len(got.Roots) != 1 {
				t.Fatalf("historical checkpoint summary changed: %s", &out)
			}
			if root := got.Roots[0]; root.ID != "notes" || root.Files != 1 || root.Bytes != 67 {
				t.Fatalf("historical checkpoint inventory changed: %+v", root)
			}
		})
	}
}
