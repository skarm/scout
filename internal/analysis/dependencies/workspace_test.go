package dependencies_test

import (
	"strings"
	"testing"

	"github.com/skarm/scout/internal/analysis/dependencies"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/report"
)

func TestWorkspaceResolution(t *testing.T) {
	const root = `{"name":"root","workspaces":["packages/*"]}`
	const manifest = `{"name":"app","version":"1.0.0","dependencies":{"lib":"^2.0.0"}}`
	const lock = `{"lockfileVersion":3,"packages":{"":` + root + `,"packages/app":` + manifest + `,"node_modules/app":{"resolved":"packages/app","link":true},"node_modules/lib":{"version":"2.1.0","dependencies":{"child":"1","wrong":"2"}},"node_modules/child":{"version":"1.2.3"},"node_modules/wrong":{"version":"1.2.3"}}}`
	for _, tc := range []struct{ name, root, lock, status string }{
		{"hoist", root, lock, "matched"},
		{"byte order mark", root, "\ufeff" + lock, "matched"},
		{"wrong workspace", strings.Replace(root, "packages/*", "src/*", 1), lock, "unverified"},
		{"excluded", strings.Replace(root, `"packages/*"`, `"packages/*","!packages/app"`, 1), lock, "unverified"},
		{"name mismatch", root, strings.Replace(lock, `"app"`, `"other"`, 1), "conflict"},
		{"version mismatch", root, strings.Replace(lock, `"1.0.0"`, `"1.1.0"`, 1), "conflict"},
		{"root mismatch", root, strings.Replace(lock, `"root"`, `"other"`, 1), "conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := []artifact.File{artifact.NewFile("package.json", []byte(tc.root), false), artifact.NewFile("packages/app/package.json", []byte(manifest), false), artifact.NewFile("package-lock.json", []byte(tc.lock), false)}
			r := dependencies.Collect(t.Context(), document.PrepareAll(t.Context(), files))
			var decl report.Dependency
			slots := map[string]report.Dependency{}
			for _, d := range r.Declarations {
				if d.Source.Path == "packages/app/package.json" {
					decl = d
				} else {
					slots[d.Module] = d
				}
			}
			if decl.LockStatus != tc.status || (decl.LockedID != "") != (tc.status == "matched") {
				t.Fatalf("invalid ownership %+v", decl)
			}
			if tc.status == "matched" && (decl.LockVersion != "2.1.0" || decl.LockedID != slots["lib"].ID || slots["lib"].Directness != "direct" || slots["child"].NPMParentID != decl.LockedID || slots["wrong"].NPMParentID != "" || !r.Manifests[2].InventoryComplete()) {
				t.Fatalf("inconsistent graph %+v", r)
			}
		})
	}
}

func TestWorkspaceLinkIdentity(t *testing.T) {
	const root = `{"workspaces":["**"],"dependencies":{"lib":"^2"}}`
	const member = `{"name":"lib","version":"2.2.0"}`
	const lock = `{"lockfileVersion":3,"packages":{"":` + root + `,"packages/lib":` + member + `,"node_modules/lib":{"link":true,"resolved":"packages/lib"}}}`
	for _, tc := range []struct {
		name, source, lock, status string
		complete                   bool
	}{
		{"exact", member, lock, "candidate", true},
		{"stale version", strings.Replace(member, "2.2.0", "2.3.0", 1), lock, "conflict", true},
		{"wrong package", strings.Replace(member, "lib", "app", 1), lock, "conflict", true},
		{"wrong slot", member, strings.Replace(lock, `"name":"lib"`, `"name":"different"`, 1), "unverified", false},
		{"escape", member, strings.ReplaceAll(lock, "packages/lib", ".."), "unverified", false},
		{"node modules", member, strings.ReplaceAll(lock, "packages/lib", "node_modules/dep"), "unverified", false},
		{"unsupported exclusion", member, strings.Replace(lock, `"**"`, `"**","!packages/[a-z]*"`, 1), "unverified", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := []artifact.File{artifact.NewFile("package.json", []byte(root), false), artifact.NewFile("packages/lib/package.json", []byte(tc.source), false), artifact.NewFile("package-lock.json", []byte(tc.lock), false)}
			r := dependencies.Collect(t.Context(), document.PrepareAll(t.Context(), files))
			if len(r.Declarations) == 0 || r.Declarations[0].LockStatus != tc.status || r.Manifests[2].InventoryComplete() != tc.complete {
				t.Fatalf("workspace %+v", r)
			}
		})
	}
}

func TestNodeModulesParentNotSearchedTwice(t *testing.T) {
	lock := `{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"1"}},"node_modules/a":{"version":"1.0.0","dependencies":{"b":"1"}},"node_modules/node_modules/b":{"version":"1.2.3"},"node_modules/b":{"version":"1.2.4"}}}`
	docs := document.PrepareAll(t.Context(), []artifact.File{artifact.NewFile("package-lock.json", []byte(lock), false)})
	r := dependencies.Collect(t.Context(), docs)
	if len(r.Declarations) != 3 || r.Declarations[1].NPMParentID != "" || r.Declarations[2].NPMParentID != r.Declarations[0].ID {
		t.Fatal(r)
	}
}
