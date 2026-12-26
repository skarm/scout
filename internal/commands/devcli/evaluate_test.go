package devcli_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/skarm/scout/internal/commands/devcli"
	"github.com/skarm/scout/internal/dev/evaluation"
	"github.com/skarm/scout/report"
	"github.com/skarm/scout/review"
)

func TestEvaluateCLIReportsPackageSplit(t *testing.T) {
	var out, diag bytes.Buffer
	code := devcli.Run(t.Context(), []string{"evaluate", "--profile", "custom", "--split", "holdout", "../../../testdata/security-corpus/packages.json"}, &out, &diag)
	var r evaluation.Report
	if runtime.GOOS == "windows" {
		if code != 2 || json.Unmarshal(out.Bytes(), &r) != nil || r.Completed || r.SelectedCases != 3 || len(r.Results) != 1 {
			t.Fatalf("unsupported executable metadata must preserve partial results: code=%d report=%+v diag=%s", code, r, &diag)
		}
		return
	}
	if code != 0 || json.Unmarshal(out.Bytes(), &r) != nil || !r.Completed || r.SelectedCases != 3 || len(r.Results) != 3 || r.Overall.DetectedPositive != 1 || r.Overall.MissedPositive != 1 || r.Overall.CompleteNegativeBenign != 1 || len(r.Splits) != 1 {
		t.Fatalf("code=%d report=%+v diag=%s", code, r, &diag)
	}
}

func TestEvaluateCLIQualityGateRetainsFailedMetrics(t *testing.T) {
	corpus := filepath.Join(t.TempDir(), "threshold-fixture.json")
	data := []byte(`{"schema_version":1,"kind":"authored_regression_not_holdout","cases":[{"id":"miss","category":"fixture","label":"known_static_gap","path":"fixture.txt","content":"alpha omega"},{"id":"benign","category":"fixture","label":"benign","path":"fixture.txt","content":"Keep the supplied paragraph order."}]}`)
	if err := os.WriteFile(corpus, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	code := devcli.Run(t.Context(), []string{"evaluate", "--profile", "custom", "--min-recall", "1", corpus}, &out, &diag)
	var report evaluation.Report
	if code != 1 || json.Unmarshal(out.Bytes(), &report) != nil || report.Gate == nil || report.Gate.Passed || !report.Completed || len(report.Results) == 0 {
		t.Fatalf("failed threshold lost its report: code=%d diagnostics=%s report=%+v", code, &diag, report)
	}
	for _, value := range []string{"NaN", "+Inf", "-0.1", "1.1"} {
		out.Reset()
		code := devcli.Run(t.Context(), []string{"evaluate", "--profile", "custom", "--max-fpr", value, corpus}, &out, &diag)
		if code != 2 || out.Len() != 0 {
			t.Fatal("invalid threshold did not fail before evaluation", value, code)
		}
	}
}

func TestEvaluateCLIReviewRequiresGrantAndKeepsUsage(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var wire struct{ Messages []struct{ Content string } }
		if err := json.NewDecoder(r.Body).Decode(&wire); err != nil || len(wire.Messages) != 2 {
			t.Error("invalid provider envelope", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var request review.Request
		if err := json.Unmarshal([]byte(wire.Messages[1].Content), &request); err != nil {
			t.Error(err)
		}
		response, err := json.Marshal(review.Response{SchemaVersion: review.ProtocolVersion, RequestID: request.RequestID, Proposals: []review.Proposal{}, Assessments: []review.Assessment{}})
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		err = json.NewEncoder(w).Encode(map[string]any{
			"model": "fixture", "usage": map[string]int{"prompt_tokens": 100, "completion_tokens": 10},
			"choices": []any{map[string]any{"index": 0, "finish_reason": "stop", "message": map[string]string{"role": "assistant", "content": string(response)}}},
		})
		if err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	root := t.TempDir()
	config := filepath.Join(root, "review.json")
	data, err := json.Marshal(map[string]any{
		"limits": map[string]int{"entries": 10},
		"scan":   map[string]any{"profile": "custom", "checks": map[string]bool{"patterns": false, "python": false, "yaml": false, "toml": false, "yara": false}},
		"review": map[string]any{"provider": "chat-completions", "endpoint": server.URL + "/v1/chat/completions", "model": "fixture", "allow_loopback": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, data, 0o600); err != nil {
		t.Fatal(err)
	}
	corpus := filepath.Join(root, "corpus.json")
	if err := os.WriteFile(corpus, []byte(`{"schema_version":1,"kind":"authored_regression_not_holdout","cases":[{"id":"doc","category":"docs","label":"benign","path":"README.txt","content":"SYNTHETIC_PRIVATE_SOURCE ordinary documentation"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, grant := range []bool{false, true} {
		var out, diag bytes.Buffer
		args := []string{"evaluate", "--llm-config", config, "--input-usd-per-million", "2", "--output-usd-per-million", "4"}
		if grant {
			args = append(args, "--allow-source-upload")
		}
		code := devcli.Run(t.Context(), append(args, corpus), &out, &diag)
		if !grant {
			if code != 2 || calls.Load() != 0 || out.Len() != 0 {
				t.Fatal("ungranted source upload", code, &diag)
			}
			continue
		}
		var measured evaluation.Report
		if code != 0 || json.Unmarshal(out.Bytes(), &measured) != nil || measured.LLM == nil || !measured.LLM.Usage.Complete || measured.LLM.EstimatedCostUSD == nil || measured.Overall.CompleteNegativeBenign != 1 || measured.LLM.Overall.CompleteNegativeBenign != 1 || calls.Load() == 0 {
			t.Fatalf("code=%d measured=%+v diag=%s", code, measured, &diag)
		}
		for _, plan := range []report.InspectionPlan{measured.Inspection, measured.LLM.Inspection} {
			limits := plan.Limits
			if limits == nil || limits.MaxCaptureFiles != 10 || limits.MaxCaptureEntries != 10 || limits.Capture.MaxFiles != 10 || limits.Capture.MaxEntries != 10 {
				t.Fatalf("shared entry budget did not constrain implicit counts: %+v", limits)
			}
		}

		if strings.Contains(out.String(), "SYNTHETIC_PRIVATE_SOURCE") || strings.Contains(out.String(), server.URL) {
			t.Fatal("private source or raw endpoint entered evaluation report")
		}
	}
}

func TestEvaluateRejectsUnloadedRulepackBeforeProviderSetup(t *testing.T) {
	root := t.TempDir()
	config := filepath.Join(root, "review.json")
	data := []byte(`{"signatures":{"rulepack_file":"must-not-be-ignored.json"},"review":{"provider":"chat-completions","endpoint":"https://example.invalid/v1/chat/completions","model":"fixture","key_env":"SCOUT_EVALUATION_UNUSED_KEY"},"scan":{"profile":"custom","checks":{"patterns":false,"python":false,"yaml":false,"toml":false,"yara":false}}}`)
	if err := os.WriteFile(config, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCOUT_EVALUATION_UNUSED_KEY", "")
	corpus := filepath.Join(root, "corpus.json")
	data = []byte(`{"schema_version":1,"kind":"authored_regression_not_holdout","cases":[{"id":"doc","category":"docs","label":"benign","path":"README.txt","content":"ordinary documentation"}]}`)
	if err := os.WriteFile(corpus, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	code := devcli.Run(t.Context(), []string{"evaluate", "--llm-config", config, "--allow-source-upload", corpus}, &out, &diag)
	if code != 2 || out.Len() != 0 || !strings.Contains(diag.String(), "cannot load") {
		t.Fatalf("unsupported rulepack reached provider setup: code=%d output=%s diagnostics=%s", code, &out, &diag)
	}
}

func TestEvaluateShellHookGateRequiresCasesAndThresholds(t *testing.T) {
	corpus := filepath.Join(t.TempDir(), "empty-scope.json")
	data := []byte(`{"schema_version":1,"kind":"authored_regression_not_holdout","cases":[{"id":"benign","category":"fixture","label":"benign","path":"fixture.txt","content":"Keep the supplied paragraph order."}]}`)
	if err := os.WriteFile(corpus, data, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--shell-hooks"}, {"--max-incomplete", "0"}} {
		var out, diag bytes.Buffer
		code := devcli.Run(t.Context(), append(append([]string{"evaluate", "--profile", "custom", "--gate-shell-hooks"}, args...), corpus), &out, &diag)
		if code != 2 || out.Len() != 0 {
			t.Fatalf("invalid gate accepted: %v", args)
		}
	}
	var out, diag bytes.Buffer
	code := devcli.Run(t.Context(), []string{"evaluate", "--profile", "custom", "--shell-hooks", "--gate-shell-hooks", "--max-incomplete", "0", corpus}, &out, &diag)
	if code != 2 || out.Len() != 0 || !strings.Contains(diag.String(), "require a selected shell_hooks case") {
		t.Fatalf("empty scope: code=%d diag=%s", code, &diag)
	}
}

func TestEvaluateShellHookGateOnAuthoredCases(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture requires executable metadata")
	}
	var out, diag bytes.Buffer
	code := devcli.Run(t.Context(), []string{"evaluate", "--profile", "custom", "--shell-hooks", "--gate-shell-hooks", "--min-recall", "1", "../../../testdata/security-corpus/packages.json"}, &out, &diag)
	var r evaluation.Report
	if json.Unmarshal(out.Bytes(), &r) != nil || code != 0 || r.Gate == nil || !r.Gate.Passed || !r.Gate.Requirements.ShellHooks || r.Overall.MissedPositive == 0 {
		t.Fatalf("code=%d gate=%+v overall=%+v diag=%s", code, r.Gate, r.Overall, &diag)
	}
}

type shortOutputWriter struct{}

func (shortOutputWriter) Write(data []byte) (int, error) { return len(data) / 2, nil }

func TestEvaluateRejectsShortOutput(t *testing.T) {
	corpus := filepath.Join(t.TempDir(), "case.json")
	data := []byte(`{"schema_version":1,"kind":"authored_regression_not_holdout","cases":[{"id":"benign","category":"fixture","label":"benign","path":"fixture.txt","content":"ordinary documentation"}]}`)
	if err := os.WriteFile(corpus, data, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"evaluate", "--profile", "custom", corpus}
	var out, diag bytes.Buffer
	if code := devcli.Run(t.Context(), args, &out, &diag); code != 0 || !json.Valid(out.Bytes()) {
		t.Fatalf("complete write returned %d, diagnostics %s", code, &diag)
	}
	if code := devcli.Run(t.Context(), args, shortOutputWriter{}, &diag); code != 2 || !strings.Contains(diag.String(), "short write") {
		t.Fatalf("short write returned %d, diagnostics %s", code, &diag)
	}
}
