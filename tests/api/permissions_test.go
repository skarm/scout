package scout_test

import (
	"slices"
	"testing"

	"github.com/skarm/scout"
	scenario "github.com/skarm/scout/internal/scantest/scenarios"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/report"
)

func TestWorkflowPermissionChanges(t *testing.T) {
	if !frontend.BackendFor("yaml").Available {
		t.Skip("YAML parser unavailable")
	}
	s := regressionScanner(t, func(o *scout.Options) { o.Checks.YAML = true })
	workflow := func(t *testing.T, permissions string) scout.Target {
		t.Helper()
		root := t.TempDir()
		if permissions != "" {
			permissions = "permissions: " + permissions + "\n"
		}
		scenario.WriteFile(t, root, ".github/workflows/check.yml", permissions+"on: push\njobs: {}\n")
		return repoTarget(t, root, "full")
	}
	for _, tc := range []struct {
		before, after       string
		expanded, uncertain bool
	}{
		{"write-all", "read-all", false, false},
		{"read-all", "write-all", true, false},
		{"{contents: read}", "{contents: read, issues: none}", false, false},
		{"{contents: read}", "{contents: write}", true, false},
		{"{contents: write}", "{contents: read}", false, false},
		{"{contents: none}", "{contents: read}", true, false},
		{"{}", "{issues: none}", false, false},
		{"read-all", "{id-token: write}", true, false},
		{"read-all", "{contents: read}", false, false},
		{"write-all", "{vulnerability-alerts: read}", false, false},
		{"write-all", "{copilot-requests: write}", false, false},
		{"read-all", "{id-token: read}", false, true},
		{"", "read-all", false, true},
		{"read-all", "", false, true},
	} {
		t.Run(tc.before+" to "+tc.after, func(t *testing.T) {
			run, err := s.Compare(t.Context(), workflow(t, tc.before), workflow(t, tc.after), scout.DefaultCompareOptions())
			if run.Comparison == nil {
				t.Fatal(err)
			}
			d := run.Comparison
			expanded := slices.ContainsFunc(d.ManifestSignals, func(s report.ManifestSignal) bool { return s.RuleID == "NV-RP1" })
			if expanded != tc.expanded || slices.Contains(d.Issues, "manifest_declaration_unverified") != tc.uncertain {
				t.Fatalf("signals %v, issues %v, error %v", d.ManifestSignals, d.Issues, err)
			}
		})
	}
}

func TestSkillToolExpansionRequiresSupportedDeclaration(t *testing.T) {
	if !frontend.BackendFor("yaml").Available {
		t.Skip("YAML parser unavailable")
	}
	skill := func(t *testing.T, tools string) scout.Target {
		t.Helper()
		root := t.TempDir()
		scenario.WriteFile(t, root, "SKILL.md", "---\nname: reader\ndescription: Read files.\nallowed-tools: "+tools+"\n---\n# Notes\n")
		return scout.Path(root)
	}
	for _, tc := range []struct {
		host, after         string
		expanded, uncertain bool
	}{
		{report.HostAgentSkills, "[Read, Write]", false, true},
		{report.HostClaudeCode, "[Read, Write]", true, false},
		{report.HostAgentSkills, "Read Bash( )", false, true},
		{report.HostAgentSkills, "Read Bash(git status:*)", true, false},
	} {
		t.Run(tc.host+"/"+tc.after, func(t *testing.T) {
			s := regressionScanner(t, func(o *scout.Options) {
				o.Checks.YAML = true
				o.Harness.Host = tc.host
			})
			run, err := s.Compare(t.Context(), skill(t, "Read"), skill(t, tc.after), scout.DefaultCompareOptions())
			if run.Comparison == nil {
				t.Fatal(err)
			}
			d := run.Comparison
			expanded := slices.ContainsFunc(d.ManifestSignals, func(s report.ManifestSignal) bool { return s.RuleID == "NV-RP1" })
			if expanded != tc.expanded || slices.Contains(d.Issues, "manifest_declaration_unverified") != tc.uncertain {
				t.Fatalf("signals %v, issues %v, error %v", d.ManifestSignals, d.Issues, err)
			}
		})
	}
}
