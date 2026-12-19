package update_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/analysis/update"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/report"
)

func TestManifestDependencyDiff(t *testing.T) {
	for _, tc := range []struct {
		name, file, before, after string
		want                      int
	}{
		{"exact", "package.json", `{"dependencies":{"lib":"1.0.0"}}`, `{"dependencies":{"lib":"2.0.0"}}`, 1},
		{"npm-range", "package.json", `{"dependencies":{"lib":"^1.0.0"}}`, `{"dependencies":{"lib":"^2.0.0"}}`, 1},
		{"group", "package.json", `{"dependencies":{"lib":"1.0.0"}}`, `{"devDependencies":{"lib":"1.0.0"}}`, 1},
		{"python-range", "requirements.txt", "requests>=2.0\n", "requests>=3.0\n", 1},
		{"operator", "requirements.txt", "requests>=2.0", "requests<=2.0", 1},
		{"pep-spacing", "requirements.txt", "requests >= 2.0, < 3.0", "requests>=2.0,<3.0", 0},
		{"key-order", "package.json", `{"name":"a","dependencies":{"lib":"^1"}}`, `{"dependencies":{"lib":"^1"},"name":"a"}`, 0},
		{"spacing", "package.json", `{"dependencies":{"lib":"^1.0.0"}}`, `{ "dependencies": { "lib": "^1.0.0" } }`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := scanText(t, tc.file, tc.before), scanText(t, tc.file, tc.after)
			if len(a.Dependencies.Declarations) != 1 || len(b.Dependencies.Declarations) != 1 {
				t.Fatal("expected one declaration per input")
			}
			d, err := update.Build(t.Context(), a, b, report.DefaultUpdateOptions())
			if err != nil {
				t.Fatal(err)
			}
			if len(d.Dependencies) != tc.want || d.Counts.DependencyChanges != tc.want {
				t.Fatalf("file changes=%d, dependency changes=%d (retained %d), want %d", len(d.Files), d.Counts.DependencyChanges, len(d.Dependencies), tc.want)
			}
		})
	}
}

func TestManifestNPMDirect(t *testing.T) {
	const data = `{"lockfileVersion":3,"packages":{"":{"name":"root","dependencies":{"lib":"1.2.3"}},"node_modules/lib":{"version":"1.2.3"}}}`
	ds := scanText(t, "package-lock.json", data).Dependencies.Declarations
	if len(ds) != 1 || ds[0].Module != "lib" {
		t.Fatal("expected lib in lockfile")
	}
	if ds[0].Indirect || ds[0].Directness != "direct" {
		t.Error("a root dependency was reported as indirect")
	}
}

func TestManifestRequirementsBOM(t *testing.T) {
	for _, prefix := range []string{"", "\ufeff"} {
		ds := scanText(t, "requirements.txt", prefix+"requests==2.0\n").Dependencies.Declarations
		if len(ds) != 1 || ds[0].Module != "requests" || ds[0].DeclaredVersion != "2.0" || ds[0].Source.ByteStart != len(prefix) || ds[0].Source.ByteEnd != len(prefix+"requests==2.0\n") {
			t.Errorf("prefix=%q: expected requests version 2.0, got %d declarations", prefix, len(ds))
		}
	}
}

func TestDuplicateFindingRetainsOriginalOffset(t *testing.T) {
	const marker = "-----BEGIN PRIVATE KEY-----"
	left := scanText(t, "notes.txt", marker+"\n"+marker)
	right := scanText(t, "notes.txt", strings.Repeat("x", len(marker))+"\n"+marker)
	for _, want := range []string{"not_observed", "introduced"} {
		d, err := update.Build(t.Context(), left, right, report.DefaultUpdateOptions())
		if err != nil || len(d.Findings) != 1 || d.Findings[0].Change != want || d.Counts.PersistentFindings != 1 {
			t.Fatalf("want only %s, got %+v, %v", want, d.Findings, err)
		}
		loc := d.Findings[0].BeforeLocation
		if want == "introduced" {
			loc = d.Findings[0].AfterLocation
		}
		if loc == nil || loc.ByteStart != 0 {
			t.Fatalf("unexpected location %+v", loc)
		}
		left, right = right, left
	}
}

func TestWorkspacePackageSlots(t *testing.T) {
	const data = `{"lockfileVersion":3,"packages":{
 "":{"workspaces":["apps/*"],"devDependencies":{"lib":"1"}},
 "apps/a":{"dependencies":{"lib":"2","@scope/hoisted":"4"}},
 "apps/b":{},
 "node_modules/lib":{"version":"1.0.0"},
 "apps/a/node_modules/lib":{"version":"2.0.0"},
 "apps/b/node_modules/lib":{"version":"3.0.0"},
 "node_modules/@scope/hoisted":{"version":"4.0.0"},
 "node_modules/lib/node_modules/lib":{"version":"5.0.0"}
 }}`
	want := map[string]string{"1.0.0": "direct", "2.0.0": "direct", "3.0.0": "indirect", "4.0.0": "direct", "5.0.0": "indirect"}
	for _, d := range scanText(t, "package-lock.json", data).Dependencies.Declarations {
		if d.Directness != want[d.DeclaredVersion] || d.Indirect != (d.Directness == "indirect") {
			t.Fatalf("unexpected dependency %+v", d)
		}
		delete(want, d.DeclaredVersion)
	}
	if len(want) != 0 {
		t.Fatal(want)
	}
	ds := scanText(t, "package-lock.json", `{"lockfileVersion":2,"packages":{"node_modules/a":{"version":"1.0.0"}}}`).Dependencies.Declarations
	if len(ds) != 1 || ds[0].Directness != "unknown" || ds[0].Indirect {
		t.Fatal(ds)
	}
}

func TestRequirementSourceBOM(t *testing.T) {
	data := "\ufeff--index-url https://private.invalid\r\nrequests==2.0\n"
	ds := scanText(t, "requirements.txt", data).Dependencies.Declarations
	if len(ds) != 1 || ds[0].DeclaredVersion != "unresolved" || ds[0].Source.ByteStart != strings.Index(data, "requests") {
		t.Fatal(ds)
	}
}

func TestDeclarationRedaction(t *testing.T) {
	ds := scanText(t, "package.json", `{"dependencies":{"lib":"https://credential@example.invalid"}}`).Dependencies.Declarations
	data, err := json.Marshal(ds)
	if err != nil || len(ds) != 1 || ds[0].DeclarationSHA256 == "" || strings.Contains(string(data), "credential") {
		t.Fatal("missing or unredacted dependency")
	}
}

func TestTOMLChangesOnlyOneDeclaration(t *testing.T) {
	if !frontend.BackendFor("toml").Available {
		t.Skip("TOML parser unavailable")
	}
	const data = "[project]\ndependencies=['a>=1','b>=2']\n"
	a := scanDependencyTOML(t, "pyproject.toml", data)
	b := scanDependencyTOML(t, "pyproject.toml", strings.Replace(data, ">=1", "<=1", 1))
	d, err := update.Build(t.Context(), a, b, report.DefaultUpdateOptions())
	if err != nil || len(d.Dependencies) != 1 || d.Dependencies[0].After[0].Module != "a" {
		t.Fatal(err, d.Dependencies)
	}
	for _, dep := range a.Dependencies.Declarations {
		if dep.Source.SpanSHA256 != dep.Source.SHA256 {
			t.Fatal(dep.Source)
		}
	}
}
