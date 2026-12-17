package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"go.yaml.in/yaml/v4"

	"github.com/skarm/scout/internal/commands/cli"
	"github.com/skarm/scout/report"
)

func TestSkillWorkflowIsPartOfOrdinaryScan(t *testing.T) {
	root := t.TempDir()
	markdown := "```sh\nprintf '%s\\n' '{\"records\":[]}' > report.json\n" +
		"jq -e 'has(\"items\")' report.json\n```\n"

	if err := os.WriteFile(filepath.Join(root, "SKILL.md"), []byte(markdown), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, extra := range [][]string{nil, {"--environment"}} {
		yamlPath := filepath.Join(t.TempDir(), "report.yaml")
		args := []string{"scan", "--profile", "custom", "--checks", "none", "--coverage", "selected", "--format", "json", "--report", "yaml=" + yamlPath}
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

		saved, err := os.ReadFile(yamlPath)
		if err != nil {
			t.Fatal(err)
		}

		var decoded report.Document
		if err := json.Unmarshal(yamlAsJSON(t, saved), &decoded); err != nil {
			t.Fatal(err)
		}
		if err := decoded.Validate(); err != nil || decoded.Run.Digest != doc.Run.Digest {
			t.Fatalf("YAML export lost report data: %v", err)
		}
	}
}

func yamlAsJSON(t *testing.T, data []byte) []byte {
	t.Helper()

	var fields map[string]any
	if err := yaml.Load(data, &fields); err != nil {
		t.Fatal(err)
	}

	encoded, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}

	return encoded
}
