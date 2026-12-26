package maintenance

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type fixtureIOProbe struct {
	*httptest.ResponseRecorder
	t           *testing.T
	reviewer    *fixtureReviewer
	read, wrote bool
	nextCase    bool
}

func (p *fixtureIOProbe) checkUnlocked() {
	p.t.Helper()
	if !p.reviewer.mu.TryLock() {
		p.t.Error("fixture mutex held during HTTP I/O")
		return
	}
	p.reviewer.mu.Unlock()
}

func (p *fixtureIOProbe) Read([]byte) (int, error) {
	p.read = true
	p.checkUnlocked()
	if p.nextCase {
		p.reviewer.generation++
	}
	return 0, io.ErrUnexpectedEOF
}

func (p *fixtureIOProbe) Write(data []byte) (int, error) {
	p.wrote = true
	p.checkUnlocked()
	return p.ResponseRecorder.Write(data)
}

func TestFixtureHTTPDoesNotHoldCaseLockDuringIO(t *testing.T) {
	reviewer := &fixtureReviewer{}
	probe := &fixtureIOProbe{ResponseRecorder: httptest.NewRecorder(), t: t, reviewer: reviewer}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", probe)
	req.ContentLength = 1
	reviewer.serve(probe, req)
	if !probe.read || !probe.wrote || probe.Code != http.StatusInternalServerError || reviewer.err == nil {
		t.Fatal("incomplete body must produce a recorded protocol failure")
	}

	reviewer.err = nil
	probe = &fixtureIOProbe{ResponseRecorder: httptest.NewRecorder(), t: t, reviewer: reviewer, nextCase: true}
	req = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", probe)
	req.ContentLength = 1
	reviewer.serve(probe, req)
	if !probe.read || !probe.wrote || probe.Code != http.StatusConflict || reviewer.err != nil {
		t.Fatal("late request affected the next case")
	}
}

func TestCLIOutputEnforcesByteLimit(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		wantBytes   int64
		wantError   error
	}{
		{name: "exact limit", input: "text", wantBytes: 4},
		{name: "over the limit", input: "texts", wantError: errKnowledgeOutputLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output := &cliOutput{limit: 4}
			n, err := io.Copy(output, io.LimitReader(strings.NewReader(tc.input), int64(len(tc.input))))
			if !errors.Is(err, tc.wantError) || n != tc.wantBytes || int64(output.data.Len()) != tc.wantBytes || output.overflow != (tc.wantError != nil) {
				t.Fatalf("copied %d bytes, retained %d bytes, overflow=%t, error=%v", n, output.data.Len(), output.overflow, err)
			}
		})
	}
}

func TestKnowledgeCasesHonorCancellationBeforeListening(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if rows, err := runKnowledgeCases(ctx, options{}, "", &fixtureReviewer{}, nil); rows != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled fixture startup returned rows=%v, err=%v", rows, err)
	}
}

func TestStaticKnowledgeExpectationsRespectAvailabilityAndGuidance(t *testing.T) {
	report := func() object {
		return object{
			"semantic":  object{"enabled": false},
			findingsKey: []any{object{"rule_id": "R1"}},
			"inspection": object{"checks": []any{object{
				"id":        "python",
				"available": true,
			}}},
			"rules": []any{object{
				"id":       "R1",
				"guidance": object{"sources": []any{object{"symbol": "topic"}}},
			}},
		}
	}
	tc := knowledgeCase{Topic: "topic", StaticExpected: "R1", RequiresPython: true}
	if found, applicable, err := checkStaticKnowledge(report(), tc); err != nil || !applicable || len(found) != 1 {
		t.Fatal("available static control rejected")
	}
	unavailable := report()
	unavailable["inspection"] = object{"checks": []any{object{"id": "python", "available": false}}}
	unavailable[findingsKey] = []any{}
	if _, applicable, err := checkStaticKnowledge(unavailable, tc); err != nil || applicable {
		t.Fatal("unavailable parser acquired a static expectation")
	}
	for _, mutate := range []func(object){func(r object) { r["semantic"] = object{"enabled": true} }, func(r object) { r[findingsKey] = []any{} }, func(r object) { r["rules"] = []any{} }} {
		value := report()
		mutate(value)
		if _, _, err := checkStaticKnowledge(value, tc); err == nil {
			t.Fatal("invalid static control/guidance accepted")
		}
	}
	forbidden := tc
	forbidden.StaticForbidden = "R1"
	if _, _, err := checkStaticKnowledge(report(), forbidden); err == nil {
		t.Fatal("forbidden static control accepted")
	}
}

func TestKnowledgeRuntimeRequiresExplicitReducedMode(t *testing.T) {
	const endpoint = "http://127.0.0.1:1234/v1/chat/completions"
	for _, reduced := range []bool{false, true} {
		args := []string{"--root", t.TempDir()}
		if reduced {
			args = append(args, "--reduced-core")
		}
		opts, err := parseOptions("check-knowledge-runtime", args, io.Discard)
		if err != nil || opts.reducedCore != reduced {
			t.Fatalf("reduced=%v: %v", reduced, err)
		}
		cfg := fixtureConfiguration(endpoint, opts.reducedCore)
		if at(cfg, "review", "endpoint") != endpoint || at(cfg, "review", "allow_loopback") != true {
			t.Fatal("fixture transport changed")
		}
		if !reduced {
			if at(cfg, "scan", "profile") != "review" || at(cfg, "scan", "checks") != nil {
				t.Fatal("default review was reduced")
			}
			continue
		}
		if at(cfg, "scan", "profile") != "custom" {
			t.Fatal("reduced fixture requires custom profile")
		}
		for _, name := range []string{"patterns", "python", "yaml", "toml", "yara"} {
			if at(cfg, "scan", "checks", name) != false {
				t.Fatalf("optional check %s was not explicitly disabled", name)
			}
		}
	}
	if _, err := parseOptions("verify-knowledge-sources", []string{"--reduced-core"}, io.Discard); err == nil {
		t.Fatal("runtime flag escaped its command")
	}
}

func TestUnselectedPythonControlRemainsInapplicable(t *testing.T) {
	input := object{"inspection": object{"checks": []any{object{
		"id": "python", "available": true, "selected": false,
	}}}}
	tc := knowledgeCase{RequiresPython: true, StaticExpected: "R1"}
	if _, applicable, err := checkStaticKnowledge(input, tc); err != nil || applicable {
		t.Fatalf("unselected check acquired a positive expectation: %v", err)
	}
	if _, _, err := checkStaticKnowledge(input, knowledgeCase{StaticExpected: "R1"}); err == nil {
		t.Fatal("unrelated static expectation was waived")
	}
}

func TestBenignCaseRequiresScriptedReview(t *testing.T) {
	reviewer := &fixtureReviewer{}
	tc := knowledgeCase{Label: "benign"}
	if err := reviewer.validateCase(object{}, object{}, tc); err == nil {
		t.Fatal("benign case passed without a review")
	}
}

func TestKnowledgeBinaryPreservesParentTraversal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix path traversal semantics")
	}

	root := t.TempDir()
	child := filepath.Join(root, "actual", "child")
	if err := os.MkdirAll(child, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(child, filepath.Join(root, "alias")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	for name, content := range map[string]string{"actual/scout": "selected", "scout": "other"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	_, sum, err := stageKnowledgeBinary(t.Context(), root+"/alias/../scout", t.TempDir())
	if err != nil || sum != digest([]byte("selected")) {
		t.Fatalf("wrong staged bytes: %s %v", sum, err)
	}
}
