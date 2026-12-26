package cli_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skarm/scout/internal/distribution/repopack"
	"github.com/skarm/scout/report"
)

func signedRepositoryPack(t *testing.T, dir string, pack repopack.Pack) []string {
	t.Helper()
	return signedBy(t, dir, pack, 27)
}

func signedBy(t *testing.T, dir string, pack repopack.Pack, seed byte) []string {
	t.Helper()
	data, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	return signedFixture(t, dir, data, "scout.repository-pack/v1/test/"+strconv.Itoa(pack.Version), pack.Version, seed)
}

func signedFixture(t *testing.T, dir string, data []byte, subject string, version int, seed byte) []string {
	t.Helper()
	digest := sha256.Sum256(data)
	hash := hex.EncodeToString(digest[:])
	statement := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"` + subject + `","digest":{"sha256":"` + hash + `"}}],"predicateType":"https://example.invalid/repository"}`)
	const typ = "application/vnd.in-toto+json"
	msg := append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(typ), typ, len(statement))), statement...)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	signed, err := json.Marshal(map[string]any{"payload": data, "envelope": map[string]any{
		"payloadType": typ, "payload": base64.StdEncoding.EncodeToString(statement), "signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg))}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	file, pub := filepath.Join(dir, "signed"), filepath.Join(dir, "key")
	writeOperatorFixture(t, file, signed)
	writeOperatorFixture(t, pub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	return []string{"--pack", file, "--pack-key", pub, "--pack-publisher", "test", "--pack-version", strconv.Itoa(version), "--pack-sha256", hash}
}

func TestRepositoryOfflinePolicy(t *testing.T) {
	dir, root := t.TempDir(), t.TempDir()
	body := []byte("inert\n")
	writeOperatorFixture(t, filepath.Join(root, "README.md"), body)
	writeOperatorFixture(t, filepath.Join(root, ".mcp.json"), []byte(`{"mcpServers":{"fixture":{"url":"https://unit.invalid/PRIVATE_URL"}}}`))
	h := sha256.Sum256(body)
	issued, expiry := time.Now().Unix()-60, time.Now().Unix()+3600
	pack := repopack.Pack{Schema: "scout.repository-pack/v1", Publisher: "test", Version: 1, Published: issued, Expires: expiry, BlockMatches: true, RequireFull: true, Indicators: []repopack.Indicator{
		{ID: "a", Kind: "sha256", Value: hex.EncodeToString(h[:]), Source: "fixture", Published: issued, Expires: expiry, Confidence: "high"},
		{ID: "b", Kind: "domain", Value: "unit.invalid", Source: "fixture", Published: issued, Expires: expiry, Confidence: "medium"},
	}}
	pins := signedRepositoryPack(t, dir, pack)
	repositoryCLI(t, 0, inspectPackArgs(pins)...)
	importArgs := append([]string{"pack", "import", "--output", filepath.Join(dir, "active")}, pins...)
	repositoryCLI(t, 0, importArgs...)
	repositoryCLI(t, 2, importArgs...)
	args := append([]string{"scan", "--coverage", "selected", "--profile", "custom", "--checks", "none", "--format", "json"}, pins...)
	raw := repositoryCLI(t, 1, append(args, root)...)
	var d report.Document
	if json.Unmarshal(raw, &d) != nil || d.Validate() != nil || d.Evaluation.Decision != report.Block || len(d.Run.Targets[0].Analysis.Repository.Matches) != 2 || bytes.Contains(raw, []byte("PRIVATE_URL")) {
		t.Fatalf("invalid match report: %.200s", raw)
	}
	repositoryCLI(t, 2, append(args, "--files", "activation", root)...)
	wrong := append([]string{"scan", "-R"}, args[1:]...)
	wrong[slices.Index(wrong, "--pack-publisher")+1] = "wrong"
	code, stdout, diagnostic := runRegressionCLI(t, append(wrong, root)...)
	if code != 2 || len(stdout) != 0 || diagnostic != "repository package signature or subject mismatch" {
		t.Fatalf("wrong publisher: code %d, stdout %.250s, stderr %s", code, stdout, diagnostic)
	}
	pack.Expires = issued + 1
	repositoryCLI(t, 2, inspectPackArgs(signedRepositoryPack(t, dir, pack))...)
}

func TestRepositoryPackAdministration(t *testing.T) {
	store := filepath.Join(t.TempDir(), "store")
	mk := func(version int, seed byte) []string {
		return signedBy(t, t.TempDir(), repopack.Pack{Schema: "scout.repository-pack/v1", Publisher: "test", Version: version, Published: time.Now().Unix() - 10, Expires: time.Now().Unix() + 3600}, seed)
	}
	one, two, three := mk(1, 27), mk(2, 27), mk(3, 28)
	act := func(args []string, previous string, code int, extra ...string) {
		call := append([]string{"pack", "activate", "--pack-store", store, "--previous-sha256", previous}, args...)
		repositoryCLI(t, code, append(call, extra...)...)
	}
	act(one, "", 0)
	act(two, "", 2)
	act(two, one[9], 0)
	act(one, two[9], 2)
	repositoryCLI(t, 2, "pack", "update", "--pack-store", store, "--previous-sha256", two[9], "--source", "https://unit.invalid/fixture", "--pack-key", one[3], "--pack-publisher", "test", "--pack-version", "3", "--pack-sha256", three[9])
	get := func(op string, pins []string, code int, extra ...string) []byte {
		call := append([]string{"pack", op, "--pack-store", store}, pins[2:]...)
		return repositoryCLI(t, code, append(call, extra...)...)
	}
	get("inspect", two, 0)
	get("rollback", one, 0, "--previous-sha256", two[9])
	act(two, one[9], 2)
	act(three, one[9], 2)
	pemData, err := os.ReadFile(one[3])
	if err != nil {
		t.Fatal(err)
	}
	act(three, one[9], 0, "--rotate-from-key-sha256", fmt.Sprintf("%x", sha256.Sum256(pemData)))
	get("inspect", one, 2)
	get("inspect", three, 0)
	var events []struct {
		Operation string `json:"operation"`
	}
	if json.Unmarshal(get("audit", three, 0), &events) != nil || len(events) != 4 || events[2].Operation != "rollback" {
		t.Fatal(events)
	}
	tree := worktree(t, map[string]string{"README.md": "ok"})
	reportData := repositoryCLI(t, 0, "scan", "--pack-store", store, "--pack-key", three[3], "--pack-publisher", "test", "--profile", "custom", "--checks", "none", "--format", "json", tree)
	var d report.Document
	if json.Unmarshal(reportData, &d) != nil || d.Validate() != nil || d.Run.Plan.Repository.PackVersion != 3 {
		t.Fatal("managed policy not bound")
	}
	raw, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{
		bytes.Replace(raw, []byte("scout.repository-pack-store/v1"), []byte("unknown"), 1),
		bytes.Replace(raw, []byte(`"current":{`), []byte(`"current":{"unknown":true,`), 1),
		bytes.Replace(raw, []byte(`"audit":[{`), []byte(`"audit":[{"unknown":true,`), 1),
		bytes.Replace(raw, []byte(`"operation":"activate"`), []byte(`"operation":"unknown"`), 1),
		bytes.Replace(raw, []byte(`"operation":"rollback"`), []byte(`"operation":"update"`), 1),
		bytes.Replace(raw, []byte(`"operation":"rollback","version":1`), []byte(`"operation":"rollback","version":2`), 1),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":2`), 1), // previous pack
	} {
		if bytes.Equal(raw, invalid) {
			t.Fatal("fixture did not change")
		}
		writeOperatorFixture(t, store, invalid)
		if len(get("audit", three, 2)) != 0 {
			t.Fatal("published audit for invalid store")
		}
	}
}

func TestRepositoryPackTrialAndExceptions(t *testing.T) {
	tree := worktree(t, map[string]string{"README.md": "plain\n", "helper.txt": "initial"})
	args := make([]string, 0, 12)
	args = append(args, "scan", "--profile", "custom", "--checks", "none", "--coverage", "selected", "--format", "json", "--project-id", "demo")
	raw := repositoryCLI(t, 0, append(args, tree)...)
	var d report.Document
	if json.Unmarshal(raw, &d) != nil || d.Validate() != nil {
		t.Fatal("invalid source report")
	}
	snap := d.Run.Targets[0].Analysis.Artifact.SnapshotSHA256
	source := filepath.Join(t.TempDir(), "report")
	writeOperatorFixture(t, source, raw)
	issued, expiry := time.Now().Unix()-60, time.Now().Unix()+2000
	v := repopack.Pack{Schema: "scout.repository-pack/v1", Version: 1, Publisher: "test", Published: issued, Expires: expiry, BlockMatches: true, AllowedSources: []string{"fixture"}, Indicators: []repopack.Indicator{{ID: "r", Kind: "sha256", Value: fmt.Sprintf("%x", sha256.Sum256([]byte("plain\n"))), Confidence: "high", Source: "fixture", Published: issued, Expires: expiry}}}
	pins := signedRepositoryPack(t, t.TempDir(), v)
	out := repositoryCLI(t, 0, append([]string{"pack", "trial", "--report", source, "--coverage", "selected"}, pins...)...)
	var trial struct {
		Changed    bool              `json:"decision_changed"`
		Evaluation report.Evaluation `json:"trial_evaluation"`
	}
	if json.Unmarshal(out, &trial) != nil || !trial.Changed || trial.Evaluation.Decision != report.Block {
		t.Fatalf("trial %.400s", out)
	}
	before := worktree(t, map[string]string{"README.md": "first"})
	after := worktree(t, map[string]string{"README.md": "second"})
	compare := make([]string, 0, 12+len(pins))
	compare = append(compare, "compare", "--changes", "activation", "--coverage", "selected", "--profile", "custom", "--checks", "none", "--format", "json")
	observed := repositoryCLI(t, 0, append(append(compare, pins...), before, after)...)
	comparison := filepath.Join(t.TempDir(), "compare.json")
	writeOperatorFixture(t, comparison, observed)
	out = repositoryCLI(t, 0, append([]string{"pack", "trial", "--report", comparison, "--coverage", "selected", "--changes", "activation"}, pins...)...)
	if json.Unmarshal(out, &trial) != nil || trial.Changed || trial.Evaluation.Decision != report.Allow {
		t.Fatalf("changed comparison policy %.400s", out)
	}
	repositoryCLI(t, 2, append([]string{"pack", "trial", "--report", source, "--changes", "activation"}, pins...)...)
	v.Exceptions = []repopack.Exception{{ID: "x", Project: "demo", Rule: "r", Path: "README.md", Scope: "full", Snapshot: snap, Reason: "local review", Expires: expiry}}
	flags := append([]string{}, args...)
	flags = append(flags, signedRepositoryPack(t, t.TempDir(), v)...)
	raw = repositoryCLI(t, 0, append(flags, tree)...)
	if json.Unmarshal(raw, &d) != nil || d.Validate() != nil || d.Run.Targets[0].Analysis.Repository.Matches[0].ExceptionID != "x" {
		t.Fatal("missing exception")
	}
	other := append([]string{}, flags...)
	for i, k := range other {
		if k == "--project-id" {
			other[i+1] = "other"
		}
	}
	repositoryCLI(t, 1, append(other, tree)...)
	writeOperatorFixture(t, filepath.Join(tree, "helper.txt"), []byte("changed"))
	repositoryCLI(t, 1, append(flags, tree)...)
	upper := v
	upper.Exceptions = slices.Clone(v.Exceptions)
	upper.Exceptions[0].Snapshot = strings.ToUpper(snap)
	repositoryCLI(t, 2, inspectPackArgs(signedRepositoryPack(t, t.TempDir(), upper))...)
	conflict := v
	duplicate := v.Exceptions[0]
	duplicate.ID = "different"
	conflict.Exceptions = []repopack.Exception{v.Exceptions[0], duplicate}
	repositoryCLI(t, 2, inspectPackArgs(signedRepositoryPack(t, t.TempDir(), conflict))...)
	v.RequiredChecks = []string{"unavailable"}
	repositoryCLI(t, 2, append([]string{"pack", "trial", "--report", source}, signedRepositoryPack(t, t.TempDir(), v)...)...)
	v.Revoked = true
	repositoryCLI(t, 2, inspectPackArgs(signedRepositoryPack(t, t.TempDir(), v))...)
}

func inspectPackArgs(pins []string) []string {
	args := append([]string{"pack", "inspect"}, pins[2:]...)
	return append(args, pins[1])
}

func TestRepositorySignatureBoundariesR15(t *testing.T) {
	v := repopack.Pack{Schema: "scout.repository-pack/v1", Version: 1, Publisher: "test", Published: time.Now().Unix() - 10, Expires: time.Now().Unix() + 120}
	pins := signedRepositoryPack(t, t.TempDir(), v)
	other := signedBy(t, t.TempDir(), v, 19)
	call := inspectPackArgs(pins)
	badKey := append([]string(nil), pins...)
	badKey[3] = other[3]
	repositoryCLI(t, 2, inspectPackArgs(badKey)...)
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	wrong := signedFixture(t, t.TempDir(), raw, "scout.repository-pack/v1/test/22", 1, 27)
	repositoryCLI(t, 2, inspectPackArgs(wrong)...)
	writeOperatorFixture(t, pins[1], []byte("{"))
	repositoryCLI(t, 2, call...)
	v.MaxAgeSeconds = 1
	repositoryCLI(t, 2, inspectPackArgs(signedRepositoryPack(t, t.TempDir(), v))...)
}

func TestRepositoryPortableApprovalR12(t *testing.T) {
	dir, tree := t.TempDir(), worktree(t, map[string]string{"README.md": "inert"})
	candidate, approved := filepath.Join(dir, "candidate"), filepath.Join(dir, "approved")
	flags := []string{"--profile", "custom", "--checks", "none", "--coverage", "selected", "--project-id", "fixture"}
	run := append([]string{"scan"}, flags...)
	repositoryCLI(t, 0, append(run, "--save-candidate", candidate, tree)...)
	var r struct {
		Digest string `json:"digest"`
	}
	if json.Unmarshal(repositoryCLI(t, 0, "state", "inspect", candidate), &r) != nil {
		t.Fatal("candidate")
	}
	approve := append([]string{"state", "approve"}, flags...)
	repositoryCLI(t, 0, append(approve, "--candidate", candidate, "--expected-digest", r.Digest, "--output", approved, tree)...)
	data, err := os.ReadFile(approved)
	if err != nil {
		t.Fatal(err)
	}
	pins := signedFixture(t, t.TempDir(), data, "scout.repository-state/v1/fixture", 1, 11)
	wrapper, err := os.ReadFile(pins[1])
	if err != nil {
		t.Fatal(err)
	}
	var signed struct {
		Envelope json.RawMessage `json:"envelope"`
	}
	if json.Unmarshal(wrapper, &signed) != nil {
		t.Fatal("invalid fixture")
	}
	envelope := filepath.Join(dir, "envelope")
	writeOperatorFixture(t, envelope, signed.Envelope)
	check := append([]string{}, run...)
	check = append(check, "--state", approved, "--state-envelope", envelope, "--state-key", pins[3], tree)
	repositoryCLI(t, 0, check...)
	writeOperatorFixture(t, approved, append(data, '\n'))
	repositoryCLI(t, 2, check...)
}
