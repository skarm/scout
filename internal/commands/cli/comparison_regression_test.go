package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/scout/internal/commands/cli"
	"github.com/skarm/scout/internal/distribution/repopack"
	"github.com/skarm/scout/review"
)

func runRegressionCLI(t *testing.T, args ...string) (int, []byte, string) {
	t.Helper()
	var out, diag bytes.Buffer
	code := cli.Run(t.Context(), args, &out, &diag)
	first, _, _ := strings.Cut(diag.String(), "\n")
	return code, out.Bytes(), first
}

func TestRegressionPackTrial(t *testing.T) {
	before := worktree(t, map[string]string{"README.md": "first\n"})
	after := worktree(t, map[string]string{"README.md": "second\n"})
	input := filepath.Join(t.TempDir(), "compare.json")
	args := []string{"compare", "-R", "--profile", "custom", "--checks", "none", "--format", "json"}
	writeOperatorFixture(t, input, unifiedCLI(t, 1, append(args, before, after)...))

	now := time.Now().Unix()
	for _, required := range []bool{true, false} {
		pins := signedRepositoryPack(t, t.TempDir(), repopack.Pack{
			Schema: "scout.repository-pack/v1", Publisher: "test", Version: 1,
			Published: now - 60, Expires: now + 3600, RequireConservative: required,
		})
		for _, scope := range []string{"conservative", "selected"} {
			for _, mode := range []string{"all", "activation"} {
				flags := append([]string{"--coverage", scope, "--changes", mode}, pins...)
				live := append(append(args, flags...), before, after)
				trial := append([]string{"pack", "trial", "--report", input}, flags...)
				liveCode, _, liveDiag := runRegressionCLI(t, live...)
				trialCode, out, trialDiag := runRegressionCLI(t, trial...)
				if required && (scope == "selected" || mode == "activation") {
					if liveCode != 2 || trialCode != 2 || len(out) != 0 {
						t.Errorf("required %s/%s: live=%d trial=%d output=%d", scope, mode, liveCode, trialCode, len(out))
					}
					continue
				}
				if liveCode == 2 || trialCode != 0 || !json.Valid(out) {
					t.Errorf("required=%v %s/%s: live=%d (%s) trial=%d (%s)", required, scope, mode, liveCode, liveDiag, trialCode, trialDiag)
				}
			}
		}
	}
}

func TestRegressionSnapshotBudget(t *testing.T) {
	first := worktree(t, map[string]string{"SKILL.md": "Summarize notes."})
	second := worktree(t, map[string]string{"SKILL.md": "Render reports."})
	dir := t.TempDir()
	input := filepath.Join(dir, "initial.json")
	unifiedCLI(t, 0, "snapshot", "create", "--root", "first="+first, "--root", "second="+second,
		"--snapshot", input, "--profile", "custom", "--checks", "none", "--format", "json")

	const budget = 4
	config := filepath.Join(dir, "limits.json")
	writeOperatorFixture(t, config, fmt.Appendf(nil, `{"limits":{"service_requests":%d}}`, budget))
	var settings struct {
		Budget  int               `json:"service_requests"`
		Sources map[string]string `json:"sources"`
	}
	if err := json.Unmarshal(unifiedCLI(t, 0, "config", "show", "--config", config), &settings); err != nil || settings.Budget != budget || settings.Sources["service_requests"] != "config" {
		t.Fatal(settings, err)
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var wire struct{ Messages []struct{ Content string } }
		if err := json.NewDecoder(r.Body).Decode(&wire); err != nil || len(wire.Messages) != 2 {
			t.Errorf("invalid local review request: messages=%d, err=%v", len(wire.Messages), err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var req review.Request
		if err := json.Unmarshal([]byte(wire.Messages[1].Content), &req); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		data, err := json.Marshal(review.Response{SchemaVersion: review.ProtocolVersion, RequestID: req.RequestID, Proposals: []review.Proposal{}, Assessments: []review.Assessment{}})
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"model": "fixture", "choices": []any{map[string]any{
				"index": 0, "finish_reason": "stop",
				"message": map[string]string{"role": "assistant", "content": string(data)},
			}},
		}); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()

	code, out, diag := runRegressionCLI(t, "snapshot", "compare", "--snapshot", input, "--profile", "custom", "--checks", "none", "--format", "json",
		"--config", config, "--review", "--allow-source-upload", "--llm-allow-loopback", "--llm-endpoint", server.URL+"/v1/chat/completions", "--llm-model", "fixture")
	var result struct {
		ExitCode *int `json:"exit_code"`
	}
	if err := json.Unmarshal(out, &result); err != nil || result.ExitCode == nil || *result.ExitCode != code {
		t.Fatalf("invalid comparison report, exit=%d, err=%v, diagnostic=%s", code, err, diag)
	}
	if n := calls.Load(); n == 0 || n > budget || code != 2 {
		t.Fatalf("limits.service_requests=%d, got %d local requests for one snapshot compare (exit %d)", budget, n, code)
	}
}

func TestHistoryCapacity(t *testing.T) {
	dir := t.TempDir()
	tree := worktree(t, map[string]string{"README.md": "sample"})
	args := []string{"scan", "-R", "--profile", "custom", "--checks", "none", "--project-id", "demo", "--history-dir", dir, tree}
	for i := range 1024 {
		writeOperatorFixture(t, filepath.Join(dir, strconv.Itoa(i)), nil)
	}
	unifiedCLI(t, 0, args...)
	unifiedCLI(t, 0, "state", "history", "--project-id", "demo", "--history-dir", dir)
	for i := range 1023 {
		writeOperatorFixture(t, filepath.Join(dir, fmt.Sprintf("%032x.receipt.json", i)), nil)
	}
	unifiedCLI(t, 2, args...)
	names, err := filepath.Glob(filepath.Join(dir, "*.receipt.json"))
	if err != nil || len(names) != 1024 {
		t.Fatalf("receipts=%d, error=%v", len(names), err)
	}
}
