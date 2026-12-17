package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/commands/cli"
	"github.com/skarm/scout/report"
)

func TestProfilePreflightAndDowngradeRejection(t *testing.T) {
	var out, errs bytes.Buffer
	if code := cli.Run(context.Background(), []string{"profiles"}, &out, &errs); code != 0 {
		t.Fatal(code, errs.String())
	}
	var profiles []string
	if err := json.Unmarshal(out.Bytes(), &profiles); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(profiles, []string{"standard", "review", "custom"}) {
		t.Fatalf("unexpected profiles: %v", profiles)
	}
	config := filepath.Join(t.TempDir(), "operator.json")
	if err := os.WriteFile(config, []byte(`{"scan":{"profile":"unknown"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errs.Reset()
	if code := cli.Run(t.Context(), []string{"config", "validate", "--config", config}, &out, &errs); code != 2 || out.Len() != 0 || !strings.Contains(errs.String(), "unknown config profile") {
		t.Fatalf("invalid config profile: code=%d stdout_bytes=%d diagnostics=%q", code, out.Len(), errs.String())
	}
	for _, args := range [][]string{
		{"profiles", "invalid"},
		{"scan", "--profile", "unknown", "--show-config"},
		{"profiles", "standard", "review"},
		{"scan", "--profile", "standard", "--checks", "python,yaml,toml,patterns", "does-not-exist"},
		{"scan", "--profile", "standard", "--checks", "yaml,toml,yara,patterns", "does-not-exist"},
		{"scan", "--profile", "standard", "--checks", "none", "does-not-exist"},
		{"scan", "--profile", "review", "--review=false", "does-not-exist"},
		{"scan", "--profile", "review", "does-not-exist"},
	} {
		out.Reset()
		errs.Reset()
		if code := cli.Run(context.Background(), args, &out, &errs); code != 2 || out.Len() != 0 || errs.Len() == 0 {
			t.Fatalf("%v: code=%d stdout_bytes=%d diagnostics=%q", args, code, out.Len(), errs.String())
		}
	}
}

func TestProfileReportAcrossFormats(t *testing.T) {
	input := filepath.Join(t.TempDir(), "readme.txt")
	if err := os.WriteFile(input, []byte("plain text"), 0o600); err != nil {
		t.Fatal(err)
	}
	available := cli.StandardProfileAvailable()
	for _, format := range []string{"json", "sarif", "markdown", "text"} {
		t.Run(format, func(t *testing.T) {
			var out, errs bytes.Buffer
			code := cli.Run(context.Background(), []string{"scan", "--profile", "standard", "--format", format, input}, &out, &errs)
			if !available {
				if code != 2 || !strings.Contains(errs.String(), "backend_unavailable") || out.Len() != 0 {
					t.Fatalf("unavailable standard profile: code=%d stdout_bytes=%d diagnostics=%q", code, out.Len(), errs.String())
				}
				return
			}
			if code != 0 || errs.Len() != 0 {
				t.Fatalf("code=%d diagnostics=%q", code, errs.String())
			}
			if !strings.Contains(out.String(), "standard") || !strings.Contains(out.String(), "selected") {
				t.Fatal("standard inspection selection missing")
			}
			if format == "json" {
				var d report.Document
				if err := json.Unmarshal(out.Bytes(), &d); err != nil {
					t.Fatal(err)
				}
				if err := d.Validate(); err != nil {
					t.Fatal(err)
				}
				if d.Run.Plan.Name != "standard" || d.Run.Plan.RequestedProfile != "standard" {
					t.Fatalf("unexpected plan: %s/%s", d.Run.Plan.Name, d.Run.Plan.RequestedProfile)
				}
				selected := make([]string, 0)
				for _, check := range d.Run.Plan.Checks {
					if check.Selected {
						selected = append(selected, check.ID)
					}
				}
				if !slices.Equal(selected, []string{"builtins", "adapted_patterns", "python", "yaml", "toml", "yara"}) {
					t.Fatalf("standard checks changed: %v", selected)
				}
			}
		})
	}
}
