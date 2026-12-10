package discovery_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/skarm/scout/internal/discovery"
	"github.com/skarm/scout/report"
)

func TestDiscoveryCoverageSeparatesClientsScopesAndKinds(t *testing.T) {
	home := canonicalTemp(t)
	project := filepath.Join(home, "repo")
	write(t, project, ".git", "gitdir: fixture")
	write(t, home, ".codex/config.toml", "[mcp_servers.local]\nenabled = false\n[plugins.example]\nenabled = true\n")
	write(t, home, ".agents/skills/helper/SKILL.md", "Help with notes.")
	write(t, home, ".claude/skills/helper/SKILL.md", "Help with notes.")
	write(t, home, ".claude.json", `{"mcpServers":{"broken":false},"projects":{`+quoted(project)+`:{"mcpServers":{"inline":{"command":"never-run"}}}}}`)
	write(t, project, ".claude/settings.json", `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"never-run"}]}]}}`)
	write(t, project, ".mcp.json", `{"mcpServers":{"shared":{"command":"never-run"}}}`)
	write(t, home, ".claude/plugins/cache/market/example/1/.claude-plugin/plugin.json", `{"name":"example"}`)
	write(t, home, ".claude/plugins/cache/market/example/1/.mcp.json", `{"mcpServers":`)

	o := options(home)
	o.Projects = []string{project}
	snapshot, err := discovery.Discover(context.Background(), o)
	if err != nil || snapshot.Complete || snapshot.Coverage == nil || snapshot.Coverage.OS != runtime.GOOS {
		t.Fatalf("expected incomplete discovery with current OS: %v, %+v", err, snapshot.Coverage)
	}

	codex := clientCoverage(t, snapshot, report.HostCodex)
	assertSystemCoverageRoot(t, codex, "/etc/codex", `C:\ProgramData\OpenAI\Codex`)
	if !slices.Contains(codex.PrecedenceReasons, "project_trust_not_checked") {
		t.Errorf("missing Codex trust limitation: %+v", codex.PrecedenceReasons)
	}
	assertCoverage(t, codex, "user", "mcp-server", "checked", 1, 0)
	assertCoverage(t, codex, "user", "plugin", "checked", 0, 1)
	assertCoverage(t, codex, "user", "skill", "checked", 1, 0)
	assertCoverage(t, codex, "project", "mcp-server", "empty", 0, 0, "no_declarations")
	assertCoverage(t, codex, "system", "skill", "skipped", 0, 0, "system_disabled")
	assertCoverage(t, codex, "user", "hook", "unsupported", 0, 0, "kind_not_in_scope")

	claude := clientCoverage(t, snapshot, report.HostClaudeCode)
	claudeRoot := "/etc/claude-code"
	if runtime.GOOS == "darwin" {
		claudeRoot = "/Library/Application Support/ClaudeCode"
	}
	assertSystemCoverageRoot(t, claude, claudeRoot, `C:\Program Files\ClaudeCode`)
	if !slices.Contains(claude.PrecedenceReasons, "project_mcp_approvals_not_resolved") {
		t.Errorf("missing Claude Code approval limitation: %+v", claude.PrecedenceReasons)
	}
	assertCoverage(t, claude, "user", "mcp-server", "partial", 0, 0, "invalid_mcp_config")
	assertCoverage(t, claude, "user", "skill", "checked", 1, 0)
	assertCoverage(t, claude, "project", "mcp-server", "checked", 2, 0)
	assertCoverage(t, claude, "project", "hook", "checked", 1, 0)
	assertCoverage(t, claude, "plugin", "mcp-server", "partial", 0, 0, "invalid_config")
	assertCoverage(t, claude, "plugin", "plugin", "checked", 1, 0)
	assertCoverage(t, claude, "plugin", "hook", "unsupported", 0, 0, "kind_not_in_scope")

	other := clientCoverage(t, snapshot, report.HostCursor)
	if other.Reason != "detailed_coverage_unavailable" || len(other.Scopes) != 0 {
		t.Fatalf("client without detail presented an assessment: %+v", other)
	}
}

func assertSystemCoverageRoot(t *testing.T, client discovery.ClientCoverage, unix, windows string) {
	t.Helper()
	root := unix
	if runtime.GOOS == "windows" {
		root = windows
	}
	for _, scope := range client.Scopes {
		if scope.Scope == "system" {
			if scope.Root != root {
				t.Errorf("system root of %s is %q, want %q", client.Agent, scope.Root, root)
			}
			return
		}
	}
	t.Errorf("missing system scope of %s", client.Agent)
}

func TestCoverageReportsSharedSourceFailureAndSkippedProject(t *testing.T) {
	home := canonicalTemp(t)
	project := filepath.Join(home, "repo")
	write(t, project, ".git", "gitdir: fixture")
	write(t, home, ".claude.json", `{"mcpServers":`)

	o := options(home)
	o.Agent = report.HostClaudeCode
	o.Projects = []string{project}
	snapshot, err := discovery.Discover(context.Background(), o)
	if err != nil || snapshot.Complete || snapshot.Coverage == nil || len(snapshot.Coverage.Clients) != 1 {
		t.Fatalf("invalid shared configuration lost: %v, %+v", err, snapshot)
	}
	claude := clientCoverage(t, snapshot, report.HostClaudeCode)
	assertCoverage(t, claude, "user", "mcp-server", "partial", 0, 0, "invalid_config")
	assertCoverage(t, claude, "project", "mcp-server", "partial", 0, 0, "invalid_config")
	assertCoverage(t, claude, "project", "command", "empty", 0, 0, "no_declarations")

	o.Projects = nil
	snapshot, err = discovery.Discover(context.Background(), o)
	if err != nil || snapshot.Complete {
		t.Fatalf("user configuration failure lost: %v, %+v", err, snapshot)
	}
	assertCoverage(t, clientCoverage(t, snapshot, report.HostClaudeCode), "project", "mcp-server", "skipped", 0, 0, "no_project_selected")
}

func TestCoverageRetainsOrdinaryClaudeHomeWithOverride(t *testing.T) {
	home := filepath.Join(canonicalTemp(t), "unavailable")
	project := canonicalTemp(t)
	write(t, project, ".git", "gitdir: fixture")
	write(t, project, ".mcp.json", `{"mcpServers":{"shared":{"command":"never-run"}}}`)
	claudeHome := canonicalTemp(t)
	write(t, claudeHome, "skills/helper/SKILL.md", "Help with notes.")

	o := options(home)
	o.Agent = report.HostClaudeCode
	o.ClaudeHome = claudeHome
	o.Projects = []string{project}
	snapshot, err := discovery.Discover(context.Background(), o)
	if err != nil || snapshot.Complete {
		t.Fatalf("expected incomplete discovery for an unavailable home: %v, %+v", err, snapshot)
	}
	claude := clientCoverage(t, snapshot, report.HostClaudeCode)
	assertCoverage(t, claude, "user", "skill", "checked", 1, 0)
	assertCoverage(t, claude, "user", "mcp-server", "partial", 0, 0, "root_unreadable")
	assertCoverage(t, claude, "project", "mcp-server", "partial", 1, 0, "root_unreadable")
}

func TestCoverageReportsMalformedClaudeProjectRegistrations(t *testing.T) {
	home := canonicalTemp(t)
	project := filepath.Join(home, "repo")
	write(t, project, ".git", "gitdir: fixture")
	o := options(home)
	o.Agent = report.HostClaudeCode
	o.Projects = []string{project}

	for _, projects := range []string{`false`, `{` + quoted(project) + `:false}`} {
		write(t, home, ".claude.json", `{"mcpServers":{"personal":{"command":"never-run"}},"projects":`+projects+`}`)
		snapshot, err := discovery.Discover(context.Background(), o)
		if err != nil || snapshot.Complete || !hasIssue(snapshot, "invalid_mcp_config") {
			t.Fatalf("malformed project registrations were accepted: %v, %+v", err, snapshot)
		}
		claude := clientCoverage(t, snapshot, report.HostClaudeCode)
		assertCoverage(t, claude, "user", "mcp-server", "checked", 1, 0)
		assertCoverage(t, claude, "project", "mcp-server", "partial", 0, 0, "invalid_mcp_config")
	}
}

func TestCoverageSeparatesReferencedPluginFilesFromManifest(t *testing.T) {
	home := canonicalTemp(t)
	const plugin = ".claude/plugins/cache/market/demo/1/"
	write(t, home, plugin+".claude-plugin/plugin.json", `{"name":"demo","mcpServers":"./missing.json"}`)
	write(t, home, plugin+"skills/helper/SKILL.md", "Help with notes.")
	o := options(home)
	o.Agent = report.HostClaudeCode
	snapshot, err := discovery.Discover(context.Background(), o)
	if err != nil || snapshot.Complete {
		t.Fatalf("expected incomplete discovery for missing referenced MCP file: %v, %+v", err, snapshot)
	}
	claude := clientCoverage(t, snapshot, report.HostClaudeCode)
	assertCoverage(t, claude, "plugin", "mcp-server", "partial", 0, 0, "file_unreadable")
	assertCoverage(t, claude, "plugin", "skill", "checked", 1, 0)
	assertCoverage(t, claude, "plugin", "plugin", "checked", 1, 0)
	assertSkippedPluginOrigins(t, claude, []discovery.ScopeSkip{{Scope: "project", Reason: "no_project_selected"}})
}

func TestCoverageAttributesPortableSkillGapToSkill(t *testing.T) {
	home := canonicalTemp(t)
	const plugin = ".codex/plugins/cache/market/demo/1/"
	write(t, home, plugin+"plugin.json", `{"$schema":"https://agent-plugins.org/schemas/1.1.0/plugin.schema.json","name":"demo"}`)
	write(t, home, plugin+"skills/helper/SKILL.md", "Help with notes.")
	link := filepath.Join(home, filepath.FromSlash(plugin+"skills/linked"))
	if err := os.Symlink(filepath.Dir(link), link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	o := options(home)
	o.Agent = report.HostCodex
	snapshot, err := discovery.Discover(context.Background(), o)
	if err != nil || snapshot.Complete {
		t.Fatalf("expected incomplete discovery for refused skill path: %v, %+v", err, snapshot)
	}
	codex := clientCoverage(t, snapshot, report.HostCodex)
	assertCoverage(t, codex, "plugin", "skill", "partial", 1, 0, "symlink_refused")
	assertCoverage(t, codex, "plugin", "mcp-server", "empty", 0, 0, "no_declarations")
	assertCoverage(t, codex, "plugin", "hook", "empty", 0, 0, "no_declarations")
	assertCoverage(t, codex, "plugin", "plugin", "checked", 1, 0)
}

func TestCoverageMarksInferredPluginPartialWhenComponentIsUnreadable(t *testing.T) {
	home := canonicalTemp(t)
	write(t, home, ".claude/plugins/cache/market/demo/1/.mcp.json", `{"mcpServers":`)

	o := options(home)
	o.Agent = report.HostClaudeCode
	snapshot, err := discovery.Discover(context.Background(), o)
	if err != nil || snapshot.Complete {
		t.Fatalf("expected incomplete discovery for unreadable manifestless package: %v, %+v", err, snapshot)
	}
	claude := clientCoverage(t, snapshot, report.HostClaudeCode)
	assertCoverage(t, claude, "plugin", "mcp-server", "partial", 0, 0, "invalid_config")
	assertCoverage(t, claude, "plugin", "plugin", "partial", 0, 0, "invalid_config")
}

func TestCoverageReportsSkippedPluginOrigins(t *testing.T) {
	home := canonicalTemp(t)
	project := filepath.Join(home, "repo")
	write(t, project, ".git", "gitdir: fixture")
	write(t, project, ".agents/skills/helper/SKILL.md", "Help with notes.")
	write(t, project, ".agents/skills/helper/.codex-plugin/plugin.json", `{"name":"project-helper"}`)
	o := options(home)
	o.Agent = report.HostCodex
	snapshot, err := discovery.Discover(context.Background(), o)
	if err != nil || !snapshot.Complete {
		t.Fatalf("operator exclusions changed overall completeness: %v, %+v", err, snapshot)
	}
	codex := clientCoverage(t, snapshot, report.HostCodex)
	assertCoverage(t, codex, "plugin", "plugin", "empty", 0, 0, "no_declarations")
	assertSkippedPluginOrigins(t, codex, []discovery.ScopeSkip{
		{Scope: "system", Reason: "system_disabled"}, {Scope: "project", Reason: "no_project_selected"},
	})

	o.Projects = []string{project}
	snapshot, err = discovery.Discover(context.Background(), o)
	if err != nil || !snapshot.Complete {
		t.Fatalf("project plugin discovery failed: %v, %+v", err, snapshot)
	}
	codex = clientCoverage(t, snapshot, report.HostCodex)
	assertCoverage(t, codex, "plugin", "plugin", "checked", 1, 0)
	assertSkippedPluginOrigins(t, codex, []discovery.ScopeSkip{{Scope: "system", Reason: "system_disabled"}})
}

func TestCoverageReportsUnvisitedScopesWhenTraversalStops(t *testing.T) {
	home := canonicalTemp(t)
	project := filepath.Join(home, "repo")
	write(t, project, ".git", "gitdir: fixture")
	o := options(home)
	o.Agent = report.HostCodex
	o.Projects = []string{project}
	o.MaxEntries = 1
	snapshot, err := discovery.Discover(context.Background(), o)
	if err != nil || snapshot.Complete {
		t.Fatalf("entry limit did not yield a partial inventory: %v, %+v", err, snapshot)
	}
	codex := clientCoverage(t, snapshot, report.HostCodex)
	assertCoverage(t, codex, "user", "skill", "partial", 0, 0, "entry_limit")
	assertCoverage(t, codex, "project", "skill", "partial", 0, 0, "entry_limit")
	assertCoverage(t, codex, "plugin", "skill", "partial", 0, 0, "entry_limit")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	snapshot, err = discovery.Discover(ctx, o)
	if err == nil || snapshot.Complete {
		t.Fatalf("cancellation did not yield a partial inventory: %v, %+v", err, snapshot)
	}
	codex = clientCoverage(t, snapshot, report.HostCodex)
	assertCoverage(t, codex, "user", "skill", "partial", 0, 0, "cancelled")
	assertCoverage(t, codex, "project", "mcp-server", "partial", 0, 0, "cancelled")
}

func clientCoverage(t *testing.T, snapshot discovery.Snapshot, agent string) discovery.ClientCoverage {
	t.Helper()
	if snapshot.Coverage != nil {
		for _, client := range snapshot.Coverage.Clients {
			if client.Agent == agent {
				if client.StateBasis != "declared_only" || client.ConfigurationPrecedence != "unresolved" || client.RuntimeTools != "not_checked" {
					t.Errorf("unexpected state basis for %s: %+v", agent, client)
				}
				return client
			}
		}
	}
	t.Fatalf("missing coverage for %s", agent)
	return discovery.ClientCoverage{}
}

func assertSkippedPluginOrigins(t *testing.T, client discovery.ClientCoverage, want []discovery.ScopeSkip) {
	t.Helper()
	for _, scope := range client.Scopes {
		if scope.Scope == "plugin" {
			if !slices.Equal(scope.SkippedOrigins, want) {
				t.Errorf("%s plugin origins skipped: %+v, want %+v", client.Agent, scope.SkippedOrigins, want)
			}
			return
		}
	}
	t.Errorf("missing plugin scope for %s", client.Agent)
}

func assertCoverage(t *testing.T, client discovery.ClientCoverage, scope, kind, status string, declarations, settings int, reasons ...string) {
	t.Helper()
	for _, row := range client.Scopes {
		if row.Scope != scope {
			continue
		}
		for _, entry := range row.Kinds {
			if entry.Kind != kind {
				continue
			}
			if entry.Status != status || entry.Declarations != declarations || entry.Settings != settings || !slices.Equal(entry.Reasons, reasons) {
				t.Errorf("%s %s %s = %+v, want %s (%d declarations, %d settings) %v", client.Agent, scope, kind, entry, status, declarations, settings, reasons)
			}
			return
		}
	}
	t.Errorf("missing coverage for %s %s %s", client.Agent, scope, kind)
}
