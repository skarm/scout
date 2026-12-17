//go:build coreonly && clicheck

package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIContractGenerated(t *testing.T) {
	checkGeneratedFiles(t, func(t *testing.T, file, command string, expected []byte) {
		actual := unifiedCLI(t, 0, strings.Fields(command)...)
		if !bytes.Equal(expected, actual) {
			t.Fatal("generated file differs, run make generate-cli")
		}
	})
}

func checkGeneratedFiles(t *testing.T, check func(*testing.T, string, string, []byte)) {
	for file, command := range map[string]string{
		"docs/reference/options.md":        "generate docs",
		"schemas/scout.cli.schema.json":    "generate schema",
		"schemas/scout.config.schema.json": "generate config-schema",
		"completions/scout.bash":           "completion bash",
		"completions/scout.zsh":            "completion zsh",
		"completions/scout.fish":           "completion fish",
	} {
		t.Run(file, func(t *testing.T) {
			expected, err := os.ReadFile(filepath.Join("..", "..", "..", file))
			if err != nil {
				t.Fatal(err)
			}
			check(t, file, command, expected)
		})
	}
}

func TestCLIContractConfigurationYAML(t *testing.T) {
	file := filepath.Join(t.TempDir(), "operator.yaml")
	writeOperatorFixture(t, file, []byte(`scan:
  coverage: selected
repository:
  files: activation
  changes: activation
limits:
  size: 32MiB
  file_size: 1MB
execution:
  workers: 3
output:
  format: markdown
`))
	raw := unifiedCLI(t, 0, "compare", "-R", "--show-config", "-c", file, "-w", "2")
	for _, field := range []string{`"coverage":"selected"`, `"files":"activation"`, `"changes":"activation"`, `"max_size":33554432`, `"max_file_size":1000000`, `"workers":2`} {
		if !bytes.Contains(raw, []byte(field)) {
			t.Fatalf("missing %s in %s", field, raw)
		}
	}
}
