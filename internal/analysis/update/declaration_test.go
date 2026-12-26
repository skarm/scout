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
	for _, prefix := range []string{"", "\ufeff", "# pinned\r", "\ufeff# pinned\r\n", "# first\n# second\r"} {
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

func TestStructuredPythonDependencyDiff(t *testing.T) {
	if !frontend.BackendFor("toml").Available {
		t.Skip("TOML parser unavailable")
	}
	for _, tc := range []struct {
		name, file, section, before, after string
		want                               int
	}{
		{"conditional", "pyproject.toml", "tool.poetry.dependencies", "{version='^1', python='>=3.9'}", "{version='^2', python='>=3.9'}", 1},
		{"reordered", "pyproject.toml", "tool.poetry.dependencies", "{version='^1', python='>=3.9'}", "{python='>=3.9', version='^1'}", 0},
		{"git-ref", "Pipfile", "packages", "{git='https://example.invalid/lib.git',ref='a'}", "{git='https://example.invalid/lib.git',ref='b'}", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefix := "[" + tc.section + "]\nlib = "
			a, b := scanDependencyTOML(t, tc.file, prefix+tc.before), scanDependencyTOML(t, tc.file, prefix+tc.after)
			if len(a.Dependencies.Declarations) != 1 || len(b.Dependencies.Declarations) != 1 {
				t.Fatal("expected one declaration per input")
			}
			d, err := update.Build(t.Context(), a, b, report.DefaultUpdateOptions())
			if err != nil || d.Counts.DependencyChanges != tc.want || len(d.Dependencies) != tc.want {
				t.Fatalf("changes=%d, want %d, err=%v", d.Counts.DependencyChanges, tc.want, err)
			}
		})
	}
}

func TestLockSourceChanges(t *testing.T) {
	const pkg = "[[package]]\nname='lib'\nversion='1.0.0'\n"
	const npm = `{"version":"1.0.0","resolved":"https://private.invalid/old.tgz"}`
	const indexes = `{"_meta":{"sources":[{"name":"first","url":"https://private.invalid/default"},{"name":"org","url":"https://private.invalid/selected"}]},`
	const named = indexes + `"default":{"lib":{"version":"==1.0.0","index":"org"}}}`
	const implicit = indexes + `"default":{"lib":{"version":"==1.0.0"}}}`
	const direct = indexes + `"default":{"lib":{"git":"https://private.invalid/project","ref":"a"}}}`
	for _, tc := range []struct {
		name, file, input, from, to string
		want                        int
	}{
		{"npm-v1", "package-lock.json", `{"lockfileVersion":1,"dependencies":{"lib":` + npm + `}}`, "old", "new", 1},
		{"npm-v1-nested", "package-lock.json", `{"lockfileVersion":1,"dependencies":{"parent":{"version":"1.0.0","dependencies":{"lib":` + npm + `}}}}`, "old", "new", 1},
		{"npm-v2", "package-lock.json", `{"lockfileVersion":2,"packages":{"node_modules/lib":` + npm + `}}`, "old", "new", 1},
		{"npm-integrity-only", "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/lib":{"version":"1.0.0","integrity":"sha256-old"}}}`, "old", "new", 0},
		{"npm-v3", "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/lib":` + npm + `}}`, "old", "new", 1},
		{"pipfile-index", "Pipfile.lock", named, "/selected", "/new", 1},
		{"pipfile-default", "Pipfile.lock", implicit, "/default", "/new", 1},
		{"pipfile-unused-default", "Pipfile.lock", named, "/default", "/new", 0},
		{"pipfile-unused-named", "Pipfile.lock", implicit, "/selected", "/new", 0},
		{"pipfile-direct", "Pipfile.lock", direct, "/default", "/new", 0},
		{"uv", "uv.lock", pkg + "source={git='https://private.invalid/repo#old'}\n", "old", "new", 1},
		{"poetry", "poetry.lock", pkg + "[package.source]\ntype='git'\nurl='https://private.invalid/repo'\nreference='old'\n", "old", "new", 1},
		{"pipfile", "Pipfile.lock", `{"default":{"lib":{"version":"==1.0.0","git":"https://private.invalid/repo","ref":"old"}}}`, "old", "new", 1},
		{"pipfile-git", "Pipfile.lock", `{"default":{"lib":{"git":"https://private.invalid/repo","ref":"old"}}}`, "old", "new", 1},
		{"reordered", "uv.lock", pkg + "source={git='repo',ref='old'}\n", "git='repo',ref='old'", "ref='old', git='repo'", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scan := scanText
			if tc.file == "uv.lock" || tc.file == "poetry.lock" {
				if !frontend.BackendFor("toml").Available {
					t.Skip("TOML parser unavailable")
				}
				scan = scanDependencyTOML
			}
			after := strings.Replace(tc.input, tc.from, tc.to, 1)
			a, b := scan(t, tc.file, tc.input), scan(t, tc.file, after)
			declarations := 1
			if tc.name == "npm-v1-nested" {
				declarations = 2
			}
			if len(a.Dependencies.Declarations) != declarations || len(b.Dependencies.Declarations) != declarations {
				t.Fatalf("expected %d declarations per lockfile", declarations)
			}
			d, err := update.Build(t.Context(), a, b, report.DefaultUpdateOptions())
			if err != nil || len(d.Dependencies) != tc.want || d.Counts.DependencyChanges != tc.want {
				t.Fatalf("declarations=%d changes=%d want %d err=%v", len(a.Dependencies.Declarations), d.Counts.DependencyChanges, tc.want, err)
			}
			if tc.want == 1 && (d.Dependencies[0].Change != "changed" || len(d.Dependencies[0].After) != 1 || d.Dependencies[0].After[0].Module != "lib") {
				t.Fatal("expected only the lib declaration to change")
			}
			data, err := json.Marshal(d.Dependencies)
			if err != nil || strings.Contains(string(data), "private.invalid") {
				t.Fatal("source URL leaked or delta encoding failed", err)
			}
		})
	}
}

func TestReplacementDeltaOwnsSource(t *testing.T) {
	const base = "module example.com/main\n\nrequire example.com/lib v1.0.0\nreplace example.com/lib => ./"
	a, b := scanText(t, "go.mod", base+"old\n"), scanText(t, "go.mod", base+"new\n")
	d, err := update.Build(t.Context(), a, b, report.DefaultUpdateOptions())
	if err != nil || len(d.Dependencies) != 1 {
		t.Fatalf("delta %v, %v", d.Dependencies, err)
	}
	before, after := d.Dependencies[0].Before[0].ReplacementSource, d.Dependencies[0].After[0].ReplacementSource
	if before == nil || after == nil || before == a.Dependencies.Declarations[0].ReplacementSource || after == b.Dependencies.Declarations[0].ReplacementSource {
		t.Fatal("replacement evidence aliases input")
	}
}

func TestMarkdownFormattingAlonePreservesComponentContext(t *testing.T) {
	const marker = "-----BEGIN PRIVATE KEY-----"
	left := scanText(t, "notes.md", "~~~text\n"+marker+"\n~~~")
	right := scanText(t, "notes.md", "Message\n"+marker+"\n")
	d, err := update.Build(t.Context(), left, right, report.DefaultUpdateOptions())
	if err != nil || d.Counts.FileChanges == 0 || d.Counts.PersistentFindings != 1 || d.Counts.FindingChanges != 0 {
		t.Fatalf("formatting changed component context: %+v, %v", d.Counts, err)
	}
}
