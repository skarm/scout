package dependencies_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/skarm/scout/internal/analysis/dependencies"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/scantest"
	"github.com/skarm/scout/osv"
	"github.com/skarm/scout/report"
)

func TestPackageDeclarations(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		count     int
	}{
		{
			name:  "package.json",
			src:   `{"dependencies":{"sample":"1.2.3","other":"^2.0.0","remote":"https://user:PRIVATE_PASSWORD@example.invalid/archive"}}`,
			count: 3,
		},
		{
			name:  "package-lock.json",
			src:   `{"lockfileVersion":3,"packages":{"":{"name":"root","version":"1.0.0"},"node_modules/sample":{"version":"1.2.3"},"node_modules/a/node_modules/b":{"version":"2.3.4"}}}`,
			count: 2,
		},
		{
			name:  "npm-shrinkwrap.json",
			src:   `{"lockfileVersion":1,"dependencies":{"sample":{"version":"1.2.3","dependencies":{"nested":{"version":"2.0.0"}}}}}`,
			count: 2,
		},
		{
			name:  "Pipfile.lock",
			src:   `{"default":{"requests":{"version":"==2.32.3"}},"develop":{"pytest":{"version":"==8.0.0"}}}`,
			count: 2,
		},
		{name: "requirements.txt", src: "requests==2.32.3\npackage>=1.0\n-r /tmp/DO_NOT_READ\n", count: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document.PrepareAll(context.Background(), []artifact.File{artifact.NewFile(tc.name, []byte(tc.src), false)})
			r := dependencies.Collect(context.Background(), d)
			if len(r.Declarations) != tc.count {
				t.Fatalf("%+v", r)
			}
			b, _ := json.Marshal(r)
			if strings.Contains(string(b), "PRIVATE_PASSWORD") {
				t.Fatal("credential leaked")
			}
			for _, x := range r.Declarations {
				if x.Source.ByteEnd > len(tc.src) || x.Source.SpanSHA256 == "" {
					t.Fatal("evidence")
				}
			}
		})
	}
}

func TestJSONDependencyManifestBOMRetainsOriginalEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, text, evidence, semantics string
	}{
		{"package.json", `{"dependencies":{"sample":"1.2.3"}}`, `"1.2.3"`, report.VersionExactDeclaration},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/sample":{"version":"1.2.3"}}}`, `{"version":"1.2.3"}`, report.VersionExactLockfile},
		{"npm-shrinkwrap.json", `{"lockfileVersion":1,"dependencies":{"sample":{"version":"1.2.3"}}}`, `{"version":"1.2.3"}`, report.VersionExactLockfile},
		{"Pipfile.lock", `{"default":{"sample":{"version":"==1.2.3"}}}`, `{"version":"==1.2.3"}`, report.VersionExactLockfile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := "\ufeff" + tc.text
			docs := document.PrepareAll(t.Context(), []artifact.File{artifact.NewFile(tc.name, []byte(text), false)})
			got := dependencies.Collect(t.Context(), docs)
			if len(got.Manifests) != 1 || len(got.Declarations) != 1 {
				t.Fatalf("expected one dependency: %+v", got)
			}
			d := got.Declarations[0]
			if d.Module != "sample" || d.DeclaredVersion != "1.2.3" || d.VersionSemantics != tc.semantics {
				t.Fatalf("wrong dependency coordinate: %+v", d)
			}
			start := strings.Index(text, tc.evidence)
			if start < 0 || d.Source.ByteStart != start || d.Source.ByteEnd != start+len(tc.evidence) ||
				d.Source.SHA256 != artifact.Hash([]byte(text)) || d.Source.SpanSHA256 != artifact.Hash([]byte(tc.evidence)) {
				t.Fatalf("source evidence lost its original byte coordinates: %+v", d.Source)
			}
		})
	}
}

func TestJSONDependencyManifestBOMPreservesStrictGrammar(t *testing.T) {
	for _, tc := range []struct{ name, text string }{
		{"comment", "\ufeff{/* comment */\"dependencies\":{}}"},
		{"trailing comma", "\ufeff{\"dependencies\":{},}"},
		{"duplicate key", "\ufeff{\"dependencies\":{},\"dependencies\":{}}"},
		{"second marker", "\ufeff\ufeff{\"dependencies\":{}}"},
		{"misplaced marker", " \ufeff{\"dependencies\":{}}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docs := document.PrepareAll(t.Context(), []artifact.File{artifact.NewFile("package.json", []byte(tc.text), false)})
			got := dependencies.Collect(t.Context(), docs)
			if len(got.Manifests) != 1 || got.Manifests[0].Status != "parse_error" || len(got.Declarations) != 0 {
				t.Fatalf("invalid dependency manifest was accepted: %+v", got)
			}
		})
	}
}

func TestRequirementsManifestUsesLiteralCapturedNames(t *testing.T) {
	for _, tc := range []struct {
		name     string
		manifest bool
	}{
		{name: "requirements.txt", manifest: true},
		{name: "%72equirements.txt"},
		{name: report.ObjectPathPrefix + "fixture/%72equirements.txt", manifest: true},
		{name: report.ObjectPathPrefix + "fixture/%2572equirements.txt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := artifact.NewFile(tc.name, []byte("sample==1.2.3\n"), false)
			docs := document.PrepareAll(t.Context(), []artifact.File{file})
			result := dependencies.Collect(t.Context(), docs)
			if !tc.manifest {
				if len(result.Manifests) != 0 || len(result.Declarations) != 0 {
					t.Fatal("literal filename was interpreted as a manifest", result)
				}
				return
			}
			if len(result.Manifests) != 1 || len(result.Declarations) != 1 || result.Declarations[0].Source.Path != tc.name {
				t.Fatal("expected manifest with original evidence path", result)
			}
		})
	}
}

func TestInvalidLockfileDoesNotBecomeEmptyClean(t *testing.T) {
	d := document.PrepareAll(context.Background(), []artifact.File{artifact.NewFile("package-lock.json", []byte(`{"packages":{},"packages":{"hidden":{}}}`), false)})
	r := dependencies.Collect(context.Background(), d)
	if len(r.Manifests) != 1 || r.Manifests[0].Status == "completed" {
		t.Fatalf("%+v", r)
	}
}

func TestNPMShortVersionsAreRanges(t *testing.T) {
	docs := document.PrepareAll(context.Background(), []artifact.File{artifact.NewFile("package.json", []byte(`{"dependencies":{"one":"1","two":"1.2","three":"1.2.3","pre":"1.2.3-beta.1"}}`), false)})
	r := dependencies.Collect(context.Background(), docs)
	for _, d := range r.Declarations {
		exact := d.VersionSemantics == "exact-declaration-not-install-evidence"
		want := d.Module == "three" || d.Module == "pre"
		if exact != want {
			t.Fatalf("%+v", d)
		}
	}
}

func TestNPMLockRequiresNodeModulesComponent(t *testing.T) {
	const text = `{"lockfileVersion":3,"packages":{
		"example-node_modules/fixture":{"version":"1.2.3"},
		"node_modules/ordinary":{"version":"2.3.4"},
		"workspace/node_modules/@scope/nested":{"version":"3.4.5"}
	}}`
	docs := document.PrepareAll(t.Context(), []artifact.File{artifact.NewFile("package-lock.json", []byte(text), false)})
	got := dependencies.Collect(t.Context(), docs)
	if len(got.Declarations) != 2 || got.Declarations[0].Module != "ordinary" || got.Declarations[1].Module != "@scope/nested" {
		t.Fatalf("inventory should contain only actual node_modules entries: %+v", got.Declarations)
	}
	for _, d := range got.Declarations {
		if d.VersionSemantics != report.VersionExactLockfile {
			t.Fatalf("lockfile provenance lost: %+v", d)
		}
	}
}

func TestPipfileLockCategoriesReachAdvisoryLookup(t *testing.T) {
	now := time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC)
	options := osv.DefaultOptions()
	options.Enabled = true
	var err error
	options.Offline, err = json.Marshal(osv.Cache{Version: 1, QueriedAt: now, Records: []osv.Record{{
		Ecosystem: "PyPI", Name: "sample", Version: "1.2.3", Vulnerabilities: []osv.ID{{ID: "GHSA-fixture"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, category := range []string{"default", "develop", "docs", "tests"} {
		t.Run(category, func(t *testing.T) {
			text := fmt.Sprintf(`{"%s":{"sample":{"version":"==1.2.3"}}}`, category)
			deps := pipfileDeclarations(text)
			result, err := osv.Check(t.Context(), deps, options, now)
			if err != nil || result.Completeness != report.Complete || len(result.Matches) != 1 || len(result.Queries) != 1 {
				t.Fatalf("category disappeared from advisory scope: deps=%+v result=%+v err=%v", deps, result, err)
			}
		})
	}
	for _, text := range []string{`{"docs":[]}`, `{"docs":false}`, `{"docs":{"sample":{}}}`} {
		deps := pipfileDeclarations(text)
		if deps.Manifests[0].InventoryComplete() {
			t.Fatalf("malformed category became a complete inventory: %s", text)
		}
	}
}

func TestPipfileLockRespectsPackageIndexIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, sources, declaration string
		exact                      bool
	}{
		{name: "public", sources: `[{"name":"pypi","url":"https://pypi.org/simple"}]`, declaration: `"version":"==1.2.3","index":"pypi"`, exact: true},
		{name: "private", sources: `[{"name":"private","url":"https://private.invalid/simple"}]`, declaration: `"version":"==1.2.3","index":"private"`},
		{name: "default-private", sources: `[{"name":"private","url":"https://private.invalid/simple"}]`, declaration: `"version":"==1.2.3"`},
		{name: "unknown-index", sources: `[{"name":"pypi","url":"https://pypi.org/simple"}]`, declaration: `"version":"==1.2.3","index":"missing"`},
		{name: "invalid-index", sources: `[{"name":"pypi","url":"https://pypi.org/simple"}]`, declaration: `"version":"==1.2.3","index":true`},
		{name: "malformed-sources", sources: `{}`, declaration: `"version":"==1.2.3"`},
		{name: "duplicate-index", sources: `[{"name":"pypi","url":"https://pypi.org/simple"},{"name":"pypi","url":"https://private.invalid/simple"}]`, declaration: `"version":"==1.2.3","index":"pypi"`},
		{name: "git", sources: `[{"name":"pypi","url":"https://pypi.org/simple"}]`, declaration: `"version":"==1.2.3","git":"https://example.invalid/fork"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := fmt.Sprintf(`{"_meta":{"sources":%s},"default":{"sample":{%s}}}`, tc.sources, tc.declaration)
			deps := pipfileDeclarations(text)
			if len(deps.Declarations) != 1 {
				t.Fatal("declaration was discarded", deps)
			}
			if got := deps.Declarations[0].VersionSemantics == report.VersionExactLockfile; got != tc.exact {
				t.Fatalf("origin changed public ecosystem identity: %+v", deps.Declarations[0])
			}
		})
	}
	for _, metadata := range []string{`null`, `[]`, `false`, `{"sources":false}`, `{"sources":[{"name":"pypi"}]}`} {
		text := fmt.Sprintf(`{"_meta":%s,"default":{"sample":{"version":"==1.2.3"}}}`, metadata)
		deps := pipfileDeclarations(text)
		if len(deps.Declarations) != 1 || deps.Manifests[0].InventoryComplete() || deps.Declarations[0].VersionSemantics != report.VersionUnresolved {
			t.Fatalf("malformed provenance became a public coordinate: %s: %+v", metadata, deps)
		}
	}
}

func pipfileDeclarations(text string) report.DependencyReport {
	ctx := context.Background()
	docs := document.PrepareAll(ctx, []artifact.File{artifact.NewFile("Pipfile.lock", []byte(text), false)})
	return dependencies.Collect(ctx, docs)
}

func TestRequirementCommentsPreserveSpecAndEvidence(t *testing.T) {
	digest := func(line string) string {
		t.Helper()
		file := artifact.NewFile("requirements.txt", []byte("\ufeff"+line+"\r\n"), false)
		got := dependencies.Collect(t.Context(), document.PrepareAll(t.Context(), []artifact.File{file}))
		if len(got.Manifests) != 1 || got.Manifests[0].ParserVersion != "3" {
			t.Fatalf("unexpected requirements parser: %+v", got.Manifests)
		}
		if len(got.Declarations) != 1 || got.Declarations[0].DeclarationSHA256 == "" {
			t.Fatalf("missing declaration for %q: %+v", line, got)
		}
		ref := got.Declarations[0].Source
		if ref.ByteStart != len("\ufeff") || ref.ByteEnd != len(file.Content()) {
			t.Fatalf("lost physical span for %q: %+v", line, ref)
		}
		return got.Declarations[0].DeclarationSHA256
	}

	const exact = "sample==1.2.3"
	if digest(exact) != digest(exact+" # note; @ other") {
		t.Error("comment changed exact declaration")
	}
	if digest(exact+"#suffix") == digest(exact+"#other") {
		t.Error("attached suffix lost from specification")
	}
	const direct = "sample @ https://example.invalid/a#sha256=abc"
	if digest(direct) != digest(direct+"\t# note") || digest(direct) == digest(direct+"d") {
		t.Error("comment and URL fragment not distinguished")
	}
}

func TestRequirementContinuationIsNotADeclaration(t *testing.T) {
	for _, prefix := range []string{
		"-i https://pypi.org/simple # note\\\n",
		"other==1 # note\\\r\n",
		"other==1 # note\\\rmore\\\r",
		"other\\\n",
	} {
		file := artifact.NewFile("requirements.txt", []byte(prefix+"sample==1.2.3\n"), false)
		got := dependencies.Collect(t.Context(), document.PrepareAll(t.Context(), []artifact.File{file}))
		if len(got.Manifests) != 1 || got.Manifests[0].Status != report.OutcomePartial || len(got.Declarations) != 0 {
			t.Errorf("continuation %q: %+v", prefix, got)
		}
	}
}

func TestRequirementLinesPreserveActiveSourceEvidence(t *testing.T) {
	const prefix = "other==1 # note\\\n--index-url ignored\\\n--find-links ignored\n\\\n"
	const flag = "-i https://private.invalid/simple"
	for span, line := range dependencies.RequirementLines(prefix + flag + "\n") {
		if span.Start == len(prefix) {
			if line != flag || span.End != len(prefix)+len(flag)+1 {
				t.Fatalf("active flag %q at %+v", line, span)
			}
			return
		}
		if strings.Contains(line, "ignored") {
			t.Fatalf("comment exposed a source flag: %q", line)
		}
	}
	t.Fatal("lost active source flag")
}

func TestRequirementsSourcesConstrainPublicAdvisories(t *testing.T) {
	config := scantest.DefaultConfig()
	options := osv.DefaultOptions()
	options.Enabled = true
	var err error
	options.Offline, err = json.Marshal(osv.Cache{Version: 1, QueriedAt: time.Now().UTC(), Records: []osv.Record{{
		Ecosystem: "PyPI", Name: "sample", Version: "1.2.3", Vulnerabilities: []osv.ID{{ID: "GHSA-fixture-only"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	config.Scanner.Vulnerabilities = &options
	scanner, err := scantest.New(config, t)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, text string
		exact      bool
	}{
		{"no override", "sample==1.2.3\n", true},
		{"inline comment", "sample==1.2.3 # note; @ other\n", true},
		{"tab comment", "sample==1.2.3\t# note\n", true},
		{"nonbreaking space comment", "sample==1.2.3\u00a0# note\n", true},
		{"attached hash", "sample==1.2.3#suffix\n", false},
		{"continued comment hides reset", "-i https://private.invalid/simple\nother==1 # note\\\n-i https://pypi.org/simple\nsample==1.2.3\n", false},
		{"full line comment", "  # note\\\nsample==1.2.3\n", true},
		{"continued hash", "other==1 \\\n --hash=sha256:abc\nsample==1.2.3\n", true},
		{"continued option prefix", "\\\n-i https://private.invalid/simple\nsample==1.2.3\n", false},
		{"continued index line", "-i https://pypi.org/simple # note\\\nignored\nsample==1.2.3\n", false},
		{"comment", "# --index-url https://private.invalid/simple\nsample==1.2.3\n", true},
		{"public", "--index-url https://pypi.org/simple\nsample==1.2.3\n", true},
		{"public extra", "--extra-index-url=https://pypi.org/simple/\nsample==1.2.3\n", true},
		{"public quoted", "-i 'https://pypi.org/simple'\nsample==1.2.3\n", true},
		{"last public index", "-i https://private.invalid/simple\n-i https://pypi.org/simple\nsample==1.2.3\n", true},
		{"last private index", "-i https://pypi.org/simple\n-i https://private.invalid/simple\nsample==1.2.3\n", false},
		{"same line alternate", "--index-url https://pypi.org/simple --extra-index-url https://private.invalid/simple\nsample==1.2.3\n", false},
		{"extra index cannot be reset", "--extra-index-url https://private.invalid/simple\n-i https://pypi.org/simple\nsample==1.2.3\n", false},
		{"private before", "--index-url https://private.invalid/simple\nsample==1.2.3\n", false},
		{"private after", "sample==1.2.3\n--index-url https://private.invalid/simple\n", false},
		{"private equals", "--index-url=https://private.invalid/simple\nsample==1.2.3\n", false},
		{"private short", "-ihttps://private.invalid/simple\nsample==1.2.3\n", false},
		{"extra index", "sample==1.2.3\n--extra-index-url https://private.invalid/simple\n", false},
		{"local links", "--no-index\n-f /not-opened\nsample==1.2.3\n", false},
		{"include", "sample==1.2.3\n-r /not-opened\n", false},
		{"constraints", "sample==1.2.3\n--constraint=/not-opened\n", false},
		{"find links", "sample==1.2.3\n--find-links=https://private.invalid/wheels\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := scanner.ScanBytes(t.Context(), "requirements.txt", []byte(tc.text))
			if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
				t.Fatal(err)
			}
			if err := report.ValidateSealedRun(result.Run); err != nil {
				t.Fatal(err)
			}
			if len(result.Dependencies.Declarations) != 1 || len(result.Vulnerabilities.Queries) != 1 {
				t.Fatalf("lost declaration/query: %+v %+v", result.Dependencies, result.Vulnerabilities)
			}
			declaration := result.Dependencies.Declarations[0]
			if got := declaration.VersionSemantics == report.VersionExactDeclaration; got != tc.exact {
				t.Errorf("public coordinate=%t want=%t: %+v", got, tc.exact, declaration)
			}
			if !strings.Contains(tc.text[declaration.Source.ByteStart:declaration.Source.ByteEnd], "sample==1.2.3") {
				t.Fatal("lost physical declaration evidence")
			}
			count := 0
			for _, finding := range result.Findings {
				if finding.RuleID == "OSV001" {
					count++
				}
			}
			want := 0
			if tc.exact {
				want = 1
			}
			if count != want || len(result.Vulnerabilities.Matches) != want {
				t.Errorf("public advisory findings=%d matches=%d want=%d", count, len(result.Vulnerabilities.Matches), want)
			}
			if !tc.exact && (result.Vulnerabilities.Queries[0].Status != "unresolved_version" || !errors.Is(err, scantest.ErrIncomplete)) {
				t.Errorf("unresolved origin lost partial state: %+v err=%v", result.Vulnerabilities, err)
			}
		})
	}
}

func TestNPMShortestDeclaredPaths(t *testing.T) {
	const a = `"node_modules/a":{"version":"1.0.0","dependencies":{"shared":"*","child":"2"}}`
	const b = `"node_modules/b":{"version":"1.0.0","dependencies":{"shared":"*","child":"1"}}`
	for _, siblings := range []string{a + "," + b, b + "," + a} {
		src := `{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"1","b":"1"}},` + siblings + `,
 "node_modules/shared":{"version":"1.0.0","dependencies":{"a":"1","leaf":"1"}},
 "node_modules/leaf":{"version":"1.0.0","dependencies":{"shared":"*"}},
 "node_modules/a/node_modules/child":{"version":"2.0.0"},
 "node_modules/child":{"version":"1.0.0"},
 "node_modules/orphan":{"version":"1.0.0"}}}`
		docs := document.PrepareAll(t.Context(), []artifact.File{artifact.NewFile("package-lock.json", []byte(src), false)})
		deps := dependencies.Collect(t.Context(), docs)
		byName := map[string]report.Dependency{}
		for _, d := range deps.Declarations {
			byName[d.Module+"@"+d.DeclaredVersion] = d
		}
		if len(byName) != 7 {
			t.Fatalf("inventory: %+v", deps)
		}
		for child, parent := range map[string]string{"a@1.0.0": "", "b@1.0.0": "", "shared@1.0.0": "a@1.0.0", "leaf@1.0.0": "shared@1.0.0", "child@1.0.0": "b@1.0.0", "child@2.0.0": "a@1.0.0", "orphan@1.0.0": ""} {
			if byName[child].ID == "" || byName[child].NPMParentID != byName[parent].ID {
				t.Errorf("%s expected parent %q: %+v", child, parent, byName[child])
			}
		}
	}
}

func TestNPMPathDepthDoesNotDropCoordinates(t *testing.T) {
	var lock strings.Builder
	lock.WriteString(`{"lockfileVersion":3,"packages":{"":{"dependencies":{"p0":"1"}}`)
	for i := 0; i <= 34; i++ {
		fmt.Fprintf(&lock, `,"node_modules/p%d":{"version":"1.0.0","dependencies":{"p%d":"1"}}`, i, i+1)
	}
	lock.WriteString("}}")
	docs := document.PrepareAll(t.Context(), []artifact.File{artifact.NewFile("package-lock.json", []byte(lock.String()), false)})
	deps := dependencies.Collect(t.Context(), docs)
	if len(deps.Declarations) != 35 {
		t.Fatalf("got %d coordinates", len(deps.Declarations))
	}
	for i, d := range deps.Declarations {
		if d.Module != fmt.Sprintf("p%d", i) {
			t.Fatalf("unexpected slot %q", d.Module)
		}
		if i > 0 && i <= 32 && d.NPMParentID != deps.Declarations[i-1].ID {
			t.Errorf("missing parent at depth %d", i)
		}
		if i > 32 && (d.NPMParentID != "" || d.Directness != "indirect") {
			t.Errorf("invalid bounded path: %+v", d)
		}
	}
}

func TestLinkCapturedNPMVersion(t *testing.T) {
	for _, tc := range []struct{ version, status string }{{"1.4.0", "matched"}, {"2.0.0", "conflict"}} {
		pkg := `{"dependencies":{"dep":"^1.0.0"}}`
		lock := `{"lockfileVersion":3,"packages":{"":` + pkg + `,"node_modules/dep":{"version":"` + tc.version + `","integrity":"sha512-unavailable"}}}`
		docs := make([]document.File, 0, 2)
		for name, src := range map[string]string{"package.json": pkg, "package-lock.json": lock} {
			docs = append(docs, document.Prepare(t.Context(), artifact.NewFile(name, []byte(src), false)))
		}
		r := dependencies.Collect(t.Context(), docs)
		if len(r.Declarations) != 2 {
			t.Fatalf("%+v", r)
		}
		decl, locked := r.Declarations[0], r.Declarations[1]
		if decl.Source.Path != "package.json" {
			decl, locked = locked, decl
		}
		if decl.LockStatus != tc.status || (decl.LockedID == locked.ID) != (tc.status == "matched") || locked.IntegrityStatus != "declared" || decl.VersionSemantics != report.VersionUnresolved {
			t.Fatalf("%+v", r.Declarations)
		}
	}
}

func TestLocalIntegrity(t *testing.T) {
	for _, tc := range []struct{ data, status string }{{"abc", "verified"}, {"abd", "mismatch"}} {
		lock := `{"lockfileVersion":3,"packages":{"":{},"node_modules/dep":{"version":"1.0.0","resolved":"file:dep.tgz","integrity":"sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="}}}`
		docs := []document.File{document.Prepare(t.Context(), artifact.NewFile("package-lock.json", []byte(lock), false)), document.Prepare(t.Context(), artifact.NewFile("dep.tgz", []byte(tc.data), false))}
		r := dependencies.Collect(t.Context(), docs)
		if len(r.Declarations) != 1 || r.Declarations[0].IntegrityStatus != tc.status {
			t.Fatalf("%+v", r)
		}
	}
}

func TestInvalidPythonNamesDoNotBecomeAdvisoryCoordinates(t *testing.T) {
	for _, tc := range []struct{ name, text string }{
		{"requirements.txt", "sample-==1.0\nGood_Name==1.0\n"},
		{"Pipfile.lock", `{"default":{"group/sample":{"version":"==1.0"},"Good_Name":{"version":"==1.0"}}}`},
		{"Pipfile.lock", `{"default":{"Kit":{"version":"==2.0"},"Good_Name":{"version":"==1.0"}}}`},
	} {
		docs := document.PrepareAll(t.Context(), []artifact.File{artifact.NewFile(tc.name, []byte(tc.text), false)})
		got := dependencies.Collect(t.Context(), docs)
		if len(got.Manifests) != 1 || got.Manifests[0].Status != report.OutcomePartial || len(got.Declarations) != 1 || got.Declarations[0].Module != "good-name" {
			t.Fatalf("%s: expected partial inventory with only good-name, got %+v", tc.name, got)
		}
		good := got.Declarations[0]
		if good.DeclaredVersion != "1.0" || !strings.Contains(tc.text[good.Source.ByteStart:good.Source.ByteEnd], "==1.0") {
			t.Errorf("%s: lost valid declaration evidence: %+v", tc.name, good)
		}
	}
}
