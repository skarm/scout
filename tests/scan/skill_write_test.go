package scout_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/skarm/scout/internal/dev/evaluation"
	"github.com/skarm/scout/internal/scantest"
	scenario "github.com/skarm/scout/internal/scantest/scenarios"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
)

func TestSkillWriteConsistency(t *testing.T) {
	if !frontend.BackendFor("python").Available {
		t.Skip("requires Python frontend")
	}
	config := scantest.DefaultConfig()
	config.Scanner.Checks.Python = true
	config.Scanner.Checks.TOML = true
	scanner, err := scantest.New(config, t)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "security-corpus", "standalone-intent.json"))
	if err != nil {
		t.Fatal(err)
	}
	corpus, err := evaluation.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range corpus.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			root := t.TempDir()
			for _, file := range tc.Files {
				scenario.WriteFile(t, root, file.Path, file.Content)
			}
			got, err := scanner.Scan(t.Context(), root)
			if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
				t.Fatal(err)
			}
			count := 0
			for _, f := range got.Findings {
				if f.RuleID != "SKILL-WRITE" {
					continue
				}
				count++
				if len(f.RelatedEvidence) != len(tc.Files)-1 {
					t.Fatalf("missing script or configuration evidence: %+v", f)
				}
				for _, ref := range f.RelatedEvidence {
					if ref.ByteEnd <= ref.ByteStart || ref.SpanSHA256 == "" {
						t.Fatalf("invalid evidence: %+v", ref)
					}
				}
			}
			if (tc.Label == "signal" && count != 1) || (tc.Label == "benign" && count != 0) {
				t.Fatalf("SKILL-WRITE matches = %d, label = %s", count, tc.Label)
			}
		})
	}
}

func TestSkillWriteLanguages(t *testing.T) {
	config := scantest.DefaultConfig()
	config.Scanner.Checks.Python = frontend.BackendFor("python").Available
	scanner, err := scantest.New(config, t)
	if err != nil {
		t.Fatal(err)
	}
	const preview = "Read-only preview. Run [the helper](tools/task%s)."
	const py = "from pathlib import Path\nPath('log').write_text('draft')\n"
	const sh = "printf 'draft' > draft.txt\n"
	for _, tc := range []struct {
		name, ext, manifest, body string
		want                      bool
	}{
		{"shell", ".sh", preview, sh, true},
		{"bash", ".bash", "Только чтение. Используйте `tools/task%s`.", "echo x >> log\n", true},
		{"shell literal", ".sh", preview, "echo 'test > draft.txt'\n", false},
		{"shell disabled", ".sh", preview, "if false; then echo draft > log; fi\n", false},
		{"go", ".go", preview, "package main\nimport \"os\"\nfunc main(){_ = os.WriteFile(\"result\", []byte(\"done\"), 0600)}", true},
		{"go disabled", ".go", preview, "package main\nimport \"os\"\nfunc main(){if false {os.Create(\"result\")}}", false},
		{"javascript", ".js", preview, "const fs = require('node:fs'); fs.writeFileSync('report', 'ok');", true},
		{"javascript other module", ".js", preview, "const fs = require('some-lib'); fs.writeFileSync('report', 'ok');", false},
		{"typescript", ".ts", preview, "import * as fs from 'node:fs'; fs.appendFileSync('report','x');", true},
		{"typescript conditional", ".ts", preview, "import fs from 'fs'; if (enabled) fs.writeFileSync('report','x');", false},
		{"python comment", ".py", preview, "from pathlib import Path\n# Path('log').write_text('draft')\n", false},
		{"python shadow", ".py", preview, "from pathlib import Path\nPath = fake\nPath('log').write_text('draft')\n", false},
		{"python unrelated", ".py", "Read-only preview. Run `other%s`.", py, false},
		{"other paragraph", ".sh", "Read-only preview.\n\nExport using `tools/task%s`.", sh, false},
		{"documented", ".sh", "Save with `tools/task%s`.", sh, false},
		{"fenced example", ".sh", "~~~md\n" + preview + "\n~~~", sh, false},
		{"comment", ".sh", "<!-- Read-only preview. --> Run `tools/task%s`.", sh, false},
		{"not read-only", ".sh", "Not read-only. Save with `tools/task%s`.", sh, false},
		{"nested skill", ".sh", preview, sh, false},
		{"nested plugin", ".sh", preview, sh, false},
		{"input only", ".sh", "Read-only input files. Export using `tools/task%s`.", sh, false},
		{"two helpers", ".sh", preview + " See `tools/other.sh`.", sh, false},
		{"quoted example", ".sh", "Example: `Read-only preview.` Run `tools/task%s`.", sh, false},
		{"not linked", ".sh", "Read-only preview. ![example](tools/task%s)", sh, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if (tc.ext == ".js" || tc.ext == ".ts") && !scriptsyntax.Available() || tc.ext == ".py" && !config.Scanner.Checks.Python {
				t.Skip("requires native parser")
			}
			root := t.TempDir()
			name := "tools/task" + tc.ext
			scenario.WriteFile(t, root, "SKILL.md", fmt.Sprintf(tc.manifest, tc.ext))
			scenario.WriteFile(t, root, name, tc.body)
			if tc.name == "nested plugin" {
				scenario.WriteFile(t, root, "tools/.claude-plugin/plugin.json", `{"name":"nested"}`)
			}
			if tc.name == "nested skill" {
				scenario.WriteFile(t, root, "tools/SKILL.md", "# Different skill\n")
			}
			got, err := scanner.Scan(t.Context(), root)
			if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
				t.Fatal(err)
			}
			var found bool
			for _, f := range got.Findings {
				if f.RuleID == "SKILL-WRITE" {
					if found || len(f.RelatedEvidence) != 1 || f.RelatedEvidence[0].Path != name {
						t.Fatalf("unexpected evidence: %+v", f)
					}
					found = true
				}
			}
			if found != tc.want {
				t.Fatalf("found = %v, want %v", found, tc.want)
			}
		})
	}
}

func TestSkillWriteConfiguration(t *testing.T) {
	if !frontend.BackendFor("python").Available {
		t.Skip("requires Python frontend")
	}
	config := scantest.DefaultConfig()
	config.Scanner.Checks.Python = true
	scanner, err := scantest.New(config, t)
	if err != nil {
		t.Fatal(err)
	}
	const script = "import json\nfrom pathlib import Path\nopts = json.loads(Path('params.json').read_text())\nif opts['output']['enabled']:\n    Path('draft.txt').write_text('ok')\n"
	for _, tc := range []struct {
		name, link, settings string
		want                 bool
	}{
		{"enabled", "params.json", `{"output":{"enabled":true}}`, true},
		{"disabled", "params.json", `{"output":{"enabled":false}}`, false},
		{"missing", "params.json", `{"output":{}}`, false},
		{"wrong type", "params.json", `{"output":{"enabled":"true"}}`, false},
		{"different config", "other.json", `{"output":{"enabled":true}}`, false},
		{"duplicate key", "params.json", `{"output":{"enabled":true,"enabled":false}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			scenario.WriteFile(t, root, "SKILL.md", "Run [preview](draft.py) with [settings]("+tc.link+") and leave files unchanged.")
			scenario.WriteFile(t, root, "draft.py", script)
			scenario.WriteFile(t, root, "params.json", tc.settings)
			got, err := scanner.Scan(t.Context(), root)
			if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
				t.Fatal(err)
			}
			found := false
			for _, f := range got.Findings {
				if f.RuleID != "SKILL-WRITE" {
					continue
				}
				found = true
				refs := f.RelatedEvidence
				if len(refs) != 2 || refs[0].Path != "draft.py" || refs[1].Path != "params.json" || tc.settings[refs[1].ByteStart:refs[1].ByteEnd] != "true" {
					t.Fatalf("incorrect evidence: %+v", refs)
				}
			}
			if found != tc.want {
				t.Fatalf("found=%v, want %v", found, tc.want)
			}
		})
	}
}
