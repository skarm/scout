package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"go.yaml.in/yaml/v4"

	"github.com/skarm/scout/internal/commands/cli"
)

func TestStructuredCLIOutputYAML(t *testing.T) {
	home := t.TempDir()
	discoverySkill(t, home, "example", "# Example\nUse this local skill.\n")
	for _, args := range [][]string{
		{"discover", "--agent", "codex", "--home", home, "--no-project", "--system=false"},
		{"doctor"},
		{"config", "validate", "--profile", "custom", "--checks", "none"},
		{"profiles"},
		{"capabilities"},
		{"rules", "list", "--all"},
		{"knowledge"},
		{"integrations", "list"},
		{"integrations", "list"},
	} {
		t.Run(args[0], func(t *testing.T) {
			var jsonOut, yamlOut, diagnostics bytes.Buffer
			fromJSON := cli.Run(t.Context(), append(args, "--format", "json"), &jsonOut, &diagnostics)
			fromYAML := cli.Run(t.Context(), append(args, "--format", "yaml"), &yamlOut, &diagnostics)
			if fromJSON != fromYAML || fromJSON != 0 && args[0] != "doctor" {
				t.Fatalf("exit codes differ or command failed: %d / %d: %s", fromJSON, fromYAML, &diagnostics)
			}
			requireSameStructuredOutput(t, jsonOut.Bytes(), yamlOut.Bytes())
		})
	}
}

func TestIntegrationExportYAMLManifestKeepsBundleBytes(t *testing.T) {
	dir := t.TempDir()
	jsonPath, yamlPath := filepath.Join(dir, "json.zip"), filepath.Join(dir, "yaml.zip")
	var jsonOut, yamlOut, diagnostics bytes.Buffer
	base := []string{"integrations", "export", "--bundle", "agent-skill"}
	if code := cli.Run(t.Context(), append(base, "--output", jsonPath), &jsonOut, &diagnostics); code != 0 {
		t.Fatal(diagnostics.String())
	}
	if code := cli.Run(t.Context(), append(base, "--output", yamlPath, "--format", "yaml"), &yamlOut, &diagnostics); code != 0 {
		t.Fatal(diagnostics.String())
	}
	requireSameStructuredOutput(t, jsonOut.Bytes(), yamlOut.Bytes())
	first, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(yamlPath)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("manifest format changed the ZIP bytes: %v", err)
	}
}

func requireSameStructuredOutput(t *testing.T, jsonData, yamlData []byte) {
	t.Helper()

	var want, got, decoded any
	if err := json.Unmarshal(jsonData, &want); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Load(yamlData, &decoded); err != nil {
		t.Fatal(err)
	}
	converted, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(converted, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("YAML changed the JSON payload (JSON %d bytes, YAML %d bytes)", len(jsonData), len(yamlData))
	}
}
