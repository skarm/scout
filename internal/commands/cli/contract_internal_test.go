//go:build coreonly && clicheck

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v5"

	"github.com/skarm/scout/internal/commands/compat"
	configfile "github.com/skarm/scout/internal/commands/config"
)

func contractFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("../../..", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Compile the published file independently of Scout's schema generator.
// Never follow external references, including in pull requests.
func contractSchema(t *testing.T, name, fragment string) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.LoadURL = func(url string) (io.ReadCloser, error) { return nil, fmt.Errorf("external schema reference %s", url) }
	file := "schemas/scout." + name + ".schema.json"
	url := "https://scout.invalid/" + file
	if err := c.AddResource(url, bytes.NewReader(contractFile(t, file))); err != nil {
		t.Fatal(err)
	}
	schema, err := c.Compile(url + fragment)
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

func TestCLIContractRegistry(t *testing.T) {
	schema := contractSchema(t, "cli", "")
	catalog := commands(t.Context())
	reference := string(contractFile(t, "docs/reference/options.md"))
	var root strings.Builder
	if code := Run(t.Context(), []string{"-h"}, &root, &root); code != 0 {
		t.Fatalf("root help returned %d", code)
	}
	for _, guide := range []string{"docs/reference/cli.md", "docs/reference/cli.ru.md"} {
		if !bytes.Contains(contractFile(t, guide), []byte("](options.md)")) {
			t.Errorf("%s missing link to complete reference", guide)
		}
	}
	var published struct {
		Definitions map[string]object `json:"$defs"`
	}
	decoder := json.NewDecoder(bytes.NewReader(contractFile(t, "schemas/scout.cli.schema.json")))
	decoder.UseNumber()
	if err := decoder.Decode(&published); err != nil {
		t.Fatal(err)
	}
	if len(schema.OneOf) != len(catalog) {
		t.Fatal("command count differs")
	}
	for name, r := range catalog {
		t.Run(name, func(t *testing.T) {
			if len(r) > 0 {
				var help strings.Builder
				r.help(name, "help-all", &help)
				if !strings.Contains(root.String(), help.String()) {
					t.Error("missing or incomplete root help section")
				}
				heading := "## `scout " + name + "`\n\n```text\n"
				if strings.Count(reference, heading) != 1 || !strings.Contains(reference, heading+help.String()+"```") {
					t.Errorf("missing, duplicate or incomplete reference section")
				}
			}
			var options *jsonschema.Schema
			for _, branch := range schema.OneOf {
				if branch.Properties["command"].Validate(name) == nil {
					if options != nil {
						t.Fatal("ambiguous command")
					}
					options = branch.Properties["options"]
				}
			}
			if options == nil {
				t.Fatal("missing command")
			}
			rules := r.rules(name)
			if len(options.AllOf) != len(rules) {
				t.Fatal("compatibility rule count differs")
			}
			for i, rule := range rules {
				compareRule(t, r, rule, options.AllOf[i])
			}
			required := rules.Validate(nil, "--") != nil
			for _, input := range []object{{"command": name}, {"command": name, "options": object{}}} {
				if (schema.Validate(input) != nil) != required {
					t.Errorf("required options mismatch for %v", input)
				}
			}
			if options.Validate(object{"unknown": true}) == nil {
				t.Error("unknown flag accepted")
			}
			props := maps.Clone(options.Properties)
			for key, o := range r {
				switch key {
				case "help", "help-all", "repo":
					continue
				}
				p := props[key]
				if p == nil {
					t.Errorf("missing --%s", key)
					continue
				}
				delete(props, key)
				if p.Ref != nil {
					p = p.Ref
				}
				_, id, _ := strings.Cut(p.Location, "#/$defs/")
				meta := published.Definitions[id]
				if meta == nil || meta["description"] != o.usage {
					t.Errorf("--%s description differs", key)
				}
				for field, want := range map[string]string{"x-short": o.short, "x-short-value": o.shortValue, "default": o.initial} {
					value, exists := meta[field]
					if field == "default" && o.repeat {
						want = ""
					}
					if exists != (want != "") || exists && fmt.Sprint(value) != want {
						t.Errorf("--%s %s: got %v, want %q", key, field, value, want)
					}
				}
				if o.repeat {
					if p.Validate([]any{}) == nil || p.Validate("single") == nil {
						t.Errorf("invalid repeat shape for --%s", key)
					}
					checkRepeatLimit(t, p, key)
					p = p.Items2020
				}
				if p == nil {
					t.Fatalf("no item schema for --%s", key)
				}
				if len(o.choices) > 0 && !reflect.DeepEqual(p.Enum, toValues(o.choices)) {
					t.Errorf("--%s choices %v, want %v", key, p.Enum, o.choices)
				}
			}
			if len(props) > 0 {
				t.Errorf("unexpected options %v", slices.Sorted(maps.Keys(props)))
			}
		})
	}
}

func checkRepeatLimit(t *testing.T, schema *jsonschema.Schema, key string) {
	t.Helper()
	limit := 64
	value := "example"
	switch key {
	case "kind":
		value = "skill"
		limit = 32
	case "include-path", "exclude-path", "project", "external-origin", "root", "exclude":
		limit = 32
	}

	values := slices.Repeat([]any{value}, limit+1)
	if err := schema.Validate(values[:limit]); err != nil {
		t.Errorf("--%s rejected %d items: %v", key, limit, err)
	}
	if schema.Validate(values) == nil {
		t.Errorf("--%s accepted %d items", key, limit+1)
	}
}

func toValues(names []string) []any {
	out := make([]any, len(names))
	for i, name := range names {
		out[i] = name
	}
	return out
}

func TestCLIContractSchemaCases(t *testing.T) {
	schema := contractSchema(t, "cli", "")
	for _, tc := range []struct {
		command string
		options object
		valid   bool
	}{
		{"scan", object{"checks": "python,yaml,python", "profile": "custom"}, false},
		{"scan", object{"checks": "test", "profile": "custom"}, false},
		{"scan", object{"checks": "none,yara", "profile": "custom"}, false},
		{"scan", object{"checks": "yara, python", "profile": "custom", "rulepack": "file"}, true},
		{"scan", object{"checks": "toml,yaml", "profile": "custom", "rulepack": "file"}, false},
		{"scan", object{"checks": "none", "profile": "custom", "yara": "rules"}, false},
		{"scan", object{"git": true, "allow-download": true, "download-sha256": "abc"}, false},
		{"scan", object{"review": true, "allow-source-upload": true}, false},
		{"scan", object{"review": true, "allow-source-upload": true, "llm-endpoint": "url", "llm-model": "demo"}, true},
		{"scan", object{"review": true, "allow-source-upload": true, "llm-endpoint": "url", "llm-model": "demo", "llm-provider": "bedrock"}, false},
		{"scan", object{"review": true, "allow-source-upload": true, "llm-endpoint": "url", "llm-model": "demo", "llm-provider": "bedrock", "llm-aws-region": "test", "llm-aws-access-key-env": "KEY", "llm-aws-secret-key-env": "OTHER"}, true},
		{"scan", object{"stdin": ""}, false},
		{"scan", object{"config": ""}, false},
		{"classify", object{"allow-source-upload": true}, false},
		{"discover", object{"snapshot": "out"}, false},
		{"discover", object{"snapshot": "out", "agent": "all"}, false},
		{"discover", object{"snapshot": "out", "agent": "codex", "project": []any{"one", "two"}}, false},
		{"discover", object{"snapshot": "out", "agent": "codex", "project": []any{"multiple"}}, true},
		{"scan --repo", object{"profile": "review"}, false},
		{"scan --repo", object{"state": ""}, false},
		{"pack inspect", object{"pack-key": "k", "pack-publisher": "p"}, false},
		{"pack inspect", object{"pack-key": "k", "pack-publisher": "p", "pack-store": "s"}, true},
		{"pack inspect", object{"pack-key": "k", "pack-publisher": "p", "pack-version": 0, "pack-sha256": "x"}, false},
		{"pack inspect", object{"pack-key": "k", "pack-publisher": "p", "pack-version": 1, "pack-sha256": "x"}, true},
		{"scan", object{"checks": "none"}, false},
		{"scan", object{"checks": "none", "profile": "custom"}, true},
		{"scan", object{"checks": "none", "config": "file"}, true},
		{"scan", object{"checks": "none", "profile": "standard", "config": "file"}, false},
		{"scan", object{"checks": "python,yaml,patterns,toml,yara"}, true},
		{"scan", object{"stdin": "x", "environment": true}, false},
		{"scan", object{"stdin": "x", "environment": false}, true},
		{"scan", object{"allow-download": false, "follow-external": true}, false},
		{"scan", object{"allow-download": true, "follow-external": true}, true},
		{"scan", object{"external-depth": 1, "allow-download": true}, false},
		{"scan", object{"allow-source-upload": true, "config": "a", "review": false}, false},
		{"scan", object{"allow-source-upload": true, "config": "a"}, true},
		{"scan", object{"review": true, "config": "file"}, false},
		{"scan", object{"osv-cache": "a", "allow-osv-network": true}, true},
		{"scan", object{"osv-snapshot-dir": "a", "allow-osv-network": true}, false},
		{"scan --repo", object{"state": "a", "project-id": "p", "state-key": "k"}, false},
		{"scan --repo", object{"state": "a", "project-id": "p", "state-key": "k", "state-envelope": "f"}, true},
		{"scan --repo", object{"policy": "a", "config": "x", "pack-store": "a"}, false},
		{"scan --repo", object{"policy": "a", "config": "x"}, true},
		{"compare --repo", object{"pr-path": "a"}, false},
		{"compare", object{"pr-provider": "github"}, false},
		{"snapshot compare", object{"snapshot": "a", "empty": true, "root": []any{"a=b"}}, false},
		{"snapshot compare", object{"snapshot": "a", "empty": false, "root": []any{"a=b"}}, true},
		{"config show", object{"defaults": true, "format": "yaml"}, true},
		{"config show", object{"defaults": true, "review": false}, false},
		{"config show", object{"defaults": false}, false},
		{"mcp", object{"transport": "http"}, false},
		{"mcp", object{"token-env": "TEST"}, false},
		{"mcp", object{"transport": "http", "token-env": "TEST"}, true},
		{"baseline create", object{"from": "file", "expires": "t", "dry-run": true, "format": "yaml"}, true},
		{"baseline create", object{"from": "file", "expires": "t", "output": "file", "format": "yaml"}, false},
		{"discover", object{"no-project": true, "project": []any{"a"}}, false},
		{"scan", object{"show-config": true, "format": "sarif"}, false},
	} {
		input := object{"command": tc.command, "options": tc.options}
		if err := schema.Validate(input); (err == nil) != tc.valid {
			t.Errorf("%v: want valid=%t, got %.400v", input, tc.valid, err)
		}
	}
}

func verifyOperatorExample(t *testing.T, schema *jsonschema.Schema, name string, data []byte, valid bool) {
	t.Helper()
	var input object
	if err := json.Unmarshal(data, &input); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	_, parseErr := configfile.Parse(data, configfile.Grants{Download: true, VulnerabilityNetwork: true, SourceUpload: true})
	schemaErr := schema.Validate(input)
	if (parseErr == nil) != valid || (schemaErr == nil) != valid {
		t.Errorf("%s: want valid=%t, parser=%v schema=%.500v", name, valid, parseErr, schemaErr)
	}
}

func TestCLIContractConfiguration(t *testing.T) {
	schema := contractSchema(t, "config", "")
	files, err := filepath.Glob("../../../examples/configs/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("config examples missing: %v", err)
	}
	for _, file := range files {
		verifyOperatorExample(t, schema, file, contractFile(t, "examples/configs/"+filepath.Base(file)), true)
	}
	for _, bad := range []string{
		`{"review":{"provider":"bedrock","key_env":"v"}}`,
		`{"remote_pins":{"url":{}}}`,
		`{"repository_policies":{"team":{"key":"a","version":1,"publisher":"a","sha256":"a","pack":"a","pack_store":"b"}}}`,
		`{"scan":{"profile":"custom"}}`, `{"scan":{"checks":{}}}`, `{"limits":{"size":"1__2MiB"}}`, `{"limits":{"files":1.2}}`,
	} {
		verifyOperatorExample(t, schema, bad, []byte(bad), false)
	}
}

// Exercise each published allOf clause in isolation so that a rejection by
// another rule cannot mask a missing or inverted requirement.
func compareRule(t *testing.T, registry flagRegistry, rule compat.Rule, clause *jsonschema.Schema) {
	t.Helper()
	for _, trigger := range append([]string{""}, rule.When...) {
		for _, target := range append([]string{""}, rule.Options...) {
			values := map[string]string{}
			input := object{}
			for _, term := range []string{trigger, target} {
				if term == "" {
					continue
				}
				key, want, present := compat.Split(term)
				o := registry[key]
				switch {
				case o.boolean:
					if present || want == "" {
						want = "false"
					}
					input[key] = want == "true"
				case o.repeat:
					if want == compat.Multiple {
						input[key] = []any{"a", "b"}
					} else {
						want = "a"
						input[key] = []any{"a"}
					}
				case o.kind == "integer":
					want = "1"
					input[key] = 1
				case key == flagChecks:
					want = "none"
					input[key] = want
				default:
					if want == "" && !present {
						want = "value"
					}
					input[key] = want
				}
				values[key] = want
			}
			err := compat.Rules{rule}.Validate(values, "--")
			if (clause.Validate(input) == nil) != (err == nil) {
				t.Fatalf("%s: schema disagrees with registry for %v", rule.Text("--"), input)
			}
		}
	}
}
