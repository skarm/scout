package cli_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skarm/scout/internal/commands/cli"
	"github.com/skarm/scout/internal/distribution/repopack"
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
