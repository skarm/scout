package discovery_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/skarm/scout/internal/discovery"
)

func parentAfterLink(t *testing.T) (string, string) {
	t.Helper()
	if filepath.Separator != '/' {
		t.Skip("Unix parent traversal")
	}
	dir := canonicalTemp(t)
	actual := filepath.Join(dir, "actual")
	child := filepath.Join(actual, "child")
	if err := os.MkdirAll(child, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "link")
	if err := os.Symlink(child, alias); err != nil {
		t.Skip(err)
	}
	return alias + "/..", actual
}

func TestDiscoveryParentAfterLink(t *testing.T) {
	home, actualHome := parentAfterLink(t)
	project, actualProject := parentAfterLink(t)
	override, actualOverride := parentAfterLink(t)
	write(t, actualHome, ".agents/skills/test/SKILL.md", "skill")
	write(t, actualProject, ".git", "")
	write(t, actualProject, ".codex/config.toml", "")
	write(t, actualOverride, "config.toml", "")
	o := options(home)
	o.Agent, o.CodexHome, o.Projects = "codex", override, []string{project}
	bindings, err := o.PinRoots(nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []discovery.RootBinding{
		{Path: home, Resolved: actualHome},
		{Path: project, Resolved: actualProject, ProjectBoundary: actualProject},
		{Path: override, Resolved: actualOverride},
	}
	if !slices.Equal(bindings, want) {
		t.Fatalf("bindings: %+v, want %+v", bindings, want)
	}
	inventory, err := discovery.Discover(t.Context(), o)
	if err != nil || !inventory.Complete {
		t.Fatalf("discovery: %+v, %v", inventory.Issues, err)
	}
	for _, name := range []string{actualHome + "/.agents/skills/test/SKILL.md", actualProject + "/.codex/config.toml", actualOverride + "/config.toml"} {
		if !slices.ContainsFunc(inventory.Sources, func(s discovery.Source) bool { return s.Path == name }) {
			t.Errorf("missing %s in %+v", name, inventory.Sources)
		}
	}
	o.MaxEntries = 1
	partial, err := discovery.Discover(t.Context(), o)
	if err != nil || partial.Complete {
		t.Fatalf("budget: %+v, %v", partial.Issues, err)
	}
	for _, name := range []string{actualHome + "/.agents/skills", actualProject + "/.codex", actualOverride} {
		if !slices.Contains(partial.ProtectedInputs(), name) {
			t.Errorf("unprotected input %s", name)
		}
	}
}

func TestDiscoveryFilterParentAfterLink(t *testing.T) {
	alias, actual := parentAfterLink(t)
	path := alias + "/missing/dir"
	missing := actual + "/missing/dir"
	o := options(actual)
	o.Agent = "codex"
	bindings, err := o.PinRoots(nil, path)
	if err != nil || len(bindings) != 2 || bindings[1].Resolved != missing {
		t.Fatalf("pinning: %+v, %v", bindings, err)
	}
	inventory := discovery.Snapshot{Targets: []string{actual}}
	selected, err := discovery.Select(t.Context(), inventory, discovery.Filters{IncludePaths: []string{path}})
	if err != nil || !slices.Equal(selected.Targets, []string{missing}) {
		t.Fatalf("include: %v, %v", selected.Targets, err)
	}
	selected, err = discovery.Select(t.Context(), inventory, discovery.Filters{ExcludePaths: []string{path}})
	if err != nil || len(selected.Targets) != 0 {
		t.Fatalf("exclude: %v, %v", selected.Targets, err)
	}
	o.Projects = []string{path}
	partial, err := discovery.Discover(t.Context(), o)
	if err != nil || partial.Complete || !slices.Contains(partial.ProtectedInputs(), actual+"/.codex") {
		t.Fatalf("missing project lost ancestor protection: %+v, %v", partial.Issues, err)
	}
	if _, err := o.PinRoots(nil, alias+"/missing/../dir"); err == nil {
		t.Fatal("unresolved parent traversal accepted")
	}
}

func TestDiscoveryParentAfterLinkRejectsUnselectedRegistration(t *testing.T) {
	alias, actual := parentAfterLink(t)
	home := canonicalTemp(t)
	project := actual + "/repo"
	selected := alias + "/repo"
	write(t, project, ".git", "")
	other := filepath.Clean(selected)
	write(t, other, ".git", "")
	write(t, home, ".claude.json", `{"projects":{`+
		quoted(project)+`:{"mcpServers":{"canonical":{}}},`+
		quoted(selected)+`:{"mcpServers":{"alias":{}}},`+
		quoted(other)+`:{"mcpServers":{"other":{}}}}}`)
	o := options(home)
	o.Agent, o.Projects = "claude-code", []string{selected}
	inventory, err := discovery.Discover(t.Context(), o)
	if err != nil || !inventory.Complete || len(inventory.Components) != 2 || slices.ContainsFunc(inventory.Components, func(c discovery.Component) bool { return c.Name == "other" }) {
		t.Fatalf("unrelated project registration: %+v, %v", inventory.Components, err)
	}
	o.Projects = []string{other}
	inventory, err = discovery.Discover(t.Context(), o)
	if err != nil || !inventory.Complete || len(inventory.Components) != 1 || inventory.Components[0].Name != "other" {
		t.Fatalf("cleaning a registration selected an unrelated project: %+v, %v", inventory.Components, err)
	}
}
