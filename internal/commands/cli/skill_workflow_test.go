package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/skarm/scout/internal/commands/cli"
	"github.com/skarm/scout/report"
)

func TestSkillWorkflowIsPartOfOrdinaryScan(t *testing.T) {
	root := t.TempDir()
	markdown := "<!-- scout:check-workflow -->\n\n```sh\nprintf '%s\\n' '{\"records\":[]}' > report.json\n" +
		"jq -e 'has(\"items\")' report.json\n```\n"

	if err := os.WriteFile(filepath.Join(root, "SKILL.md"), []byte(markdown), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, extra := range [][]string{nil, {"--environment"}} {
		args := []string{"scan", "--profile", "custom", "--checks", "none", "--scope", "selected", "--format", "json"}
		args = append(append(args, extra...), root)

		var out, diagnostics bytes.Buffer
		if code := cli.Run(t.Context(), args, &out, &diagnostics); code != 0 {
			t.Fatalf("scan %v: exit %d: %s", extra, code, diagnostics.String())
		}

		var doc report.Document
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}

		if len(doc.Run.Targets) != 1 {
			t.Fatal("expected one target")
		}

		section := doc.Run.Targets[0].Analysis.SkillWorkflows
		if section == nil || section.Mismatches != 1 || doc.Evaluation.Decision != report.Allow {
			t.Fatalf("scan %v: unexpected result: %v %+v", extra, doc.Evaluation.Decision, section)
		}
	}
}
