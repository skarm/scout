// Exercises private implementation details and package fixtures.
package dependencies

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/report"
)

func TestVendorInventoryExactLimit(t *testing.T) {
	var text strings.Builder
	for i := range maxDeclarations {
		text.WriteString("# example.com/pkg" + strconv.Itoa(i) + " v1.0.0\n")
	}
	text.WriteString("## explicit\n# example.com/pkg0 => ./local\n")
	for _, tc := range []struct{ extra, want string }{
		{"", report.OutcomeCompleted},
		{"# example.com/extra v1.0.0\n", report.OutcomePartial},
	} {
		file := artifact.NewFile("vendor/modules.txt", []byte(text.String()+tc.extra), false)
		got := Collect(t.Context(), document.PrepareAll(t.Context(), []artifact.File{file}))
		if len(got.Declarations) != maxDeclarations || len(got.Manifests) != 1 || got.Manifests[0].Status != tc.want {
			t.Errorf("want %s at limit, got %d declarations, manifests=%+v", tc.want, len(got.Declarations), got.Manifests)
		}
	}
}

func TestTrustedNPMResolutionGrammar(t *testing.T) {
	for _, tc := range []struct {
		text    string
		trusted bool
	}{
		{text: `null`, trusted: false},
		{text: `1`, trusted: false},
		{text: `"https://registry.npmjs.org/sample/-/sample-1.2.3.tgz"`, trusted: true},
		{text: `"http://registry.npmjs.org/sample"`, trusted: false},
		{text: `"https://other.invalid/sample"`, trusted: false},
		{text: `"https://user:secret@registry.npmjs.org/sample"`, trusted: false},
		{text: `"https://registry.npmjs.org/sample?q=1"`, trusted: false},
		{text: `"https://registry.npmjs.org/sample#fragment"`, trusted: false},
		{text: `"https://%"`, trusted: false},
	} {
		n, err := jsonconfig.Parse(context.Background(), tc.text)
		if err != nil {
			t.Fatal(err)
		}
		if trustedNPMResolution(n) != tc.trusted {
			t.Fatal(tc)
		}
	}
	if !trustedNPMResolution(nil) {
		t.Fatal("absent origin should retain declaration semantics")
	}
}

func TestUVRegistryRejectsConflictingSources(t *testing.T) {
	for _, key := range []string{"url", "git", "path", "directory", "editable", "virtual"} {
		source, err := jsonconfig.Parse(t.Context(), `{"registry":"https://pypi.org/simple","`+key+`":"other"}`)
		if err != nil {
			t.Fatal(err)
		}
		if pythonRegistrySource(source, uvLockName) {
			t.Errorf("conflicting %q source became a public coordinate", key)
		}
	}
}

func TestUVSourceNameCannotAliasPublicPackage(t *testing.T) {
	for _, tc := range []struct {
		key  string
		want bool
	}{{"Kit", false}, {"Kit", true}} {
		root, err := jsonconfig.Parse(t.Context(), `{"tool":{"uv":{"sources":{"`+tc.key+`":{"index":"public"}},"index":[{"name":"public","url":"https://pypi.org/simple"},{"url":"https://private.invalid/simple","default":true}]}}}`)
		if err != nil {
			t.Fatal(err)
		}
		p := pyprojectSourcePolicy(t.Context(), root, nil)
		if got := p.permits("kit"); got != tc.want {
			t.Errorf("index override for %q applied to kit: %t", tc.key, got)
		}
	}
}

func TestPythonTOMLDeclarationsRetainIncompleteStates(t *testing.T) {
	if !frontend.BackendFor("toml").Available {
		t.Skip("TOML parser unavailable in this build")
	}
	options := frontend.DefaultOptions()
	options.TOML = true
	registry, err := parse.WithFrontends(options)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, text string
		count      int
		complete   bool
		unresolved bool
	}{
		{
			name:     "pyproject.toml",
			text:     "[project]\ndependencies=['requests==2.32.3']\n[project.optional-dependencies]\ntest=['pytest>=8']\n[build-system]\nrequires=['build==1.0']\n",
			count:    3,
			complete: false,
		},
		{
			name:     "pyproject.toml",
			text:     "[tool.poetry.dependencies]\npython='^3.12'\nrequests={version='^2',source='other'}\n[tool.poetry.dev-dependencies]\npytest='^8'\n[tool.poetry.group.dev]\n",
			count:    2,
			complete: false,
		},
		{
			name:     "pyproject.toml",
			text:     "[project]\ndependencies=false\noptional-dependencies=false\n",
			count:    0,
			complete: false,
		},
		{name: "pyproject.toml", text: "[project]\ndependencies=[1,'@invalid']\n", count: 0, complete: false},
		{name: "pyproject.toml", text: "[tool.poetry]\ndependencies=false\n", count: 0, complete: false},
		{
			name:     "Pipfile",
			text:     "[packages]\nrequests='==2.32.3'\n[dev-packages]\npytest={version='>=8'}\n",
			count:    2,
			complete: false,
		},
		{name: "Pipfile", text: "packages=[]\n", count: 0, complete: false},
		{
			name:     "uv.lock",
			text:     "[[package]]\nname='requests'\nversion='2.32.3'\nsource={registry='https://pypi.org/simple'}\n",
			count:    1,
			complete: true,
		},
		{
			name:     "uv.lock",
			text:     "[[package]]\nname='requests'\nversion='2.32.3'\nsource={registry='https://other.invalid/simple'}\n",
			count:    1,
			complete: false,
		},
		{name: "uv.lock", text: "[[package]]\nname='requests'\nversion='2.32.3'\nsource={registry=''}\n", count: 1, complete: false, unresolved: true},
		{name: "uv.lock", text: "[[package]]\nname='requests'\nversion='2.32.3'\nsource={registry='',url='https://pypi.org/simple'}\n", count: 1, unresolved: true},
		{name: "uv.lock", text: "[[package]]\nname='requests'\nversion='2.32.3'\nsource={registry='https://pypi.org/simple',url='https://private.invalid/simple'}\n", count: 1, unresolved: true},
		{name: "uv.lock", text: "[[package]]\nname='requests'\nversion='2.32.3'\nsource={registry='https://pypi.org/simple',git='https://private.invalid/repo'}\n", count: 1, unresolved: true},
		{name: "poetry.lock", text: "[[package]]\nname='requests'\nversion='2.32.3'\nsource={type='legacy',url='https://private.invalid/simple',registry='https://pypi.org/simple'}\n", count: 1, unresolved: true},
		{name: "uv.lock", text: "[[package]]\nversion='2.32.3'\n", count: 0, complete: false},
		{name: "uv.lock", text: "[[package]]\nname='Kit'\nversion='1.0'\nsource={registry='https://pypi.org/simple'}\n", count: 0, complete: false},
		{
			name:     "poetry.lock",
			text:     "[[package]]\nname='requests'\nversion='2.32.3'\nsource={type='legacy',url='https://pypi.org/simple/'}\n",
			count:    1,
			complete: true,
		},
		{
			name:     "poetry.lock",
			text:     "[[package]]\nname='requests'\nversion='2.32.3'\nsource={type='git',url='https://other.invalid'}\n",
			count:    1,
			complete: false,
		},
		{name: "poetry.lock", text: "[[package]]\nname='requests'\nversion='2.32.3'\nsource={type='legacy'}\n", count: 1, complete: false, unresolved: true},
		{name: "poetry.lock", text: "[[package]]\nname='requests'\nversion='2.32.3'\nsource={type='index',url=''}\n", count: 1, complete: false, unresolved: true},
		{name: "poetry.lock", text: "package=false\n", count: 0, complete: false},
	} {
		t.Run(tc.name+tc.text, func(t *testing.T) {
			docs := document.PrepareAllWithRegistry(context.Background(), []artifact.File{artifact.NewFile(tc.name, []byte(tc.text), false)}, registry)
			r := Collect(context.Background(), docs)
			if len(r.Declarations) != tc.count || len(r.Manifests) != 1 || r.Manifests[0].InventoryComplete() != tc.complete {
				t.Fatal(r)
			}
			if tc.unresolved && r.Declarations[0].VersionSemantics != report.VersionUnresolved {
				t.Fatal("incomplete registry source became a public advisory coordinate", r.Declarations[0])
			}
		})
	}
}

func TestPipfileTOMLCategoriesAndOrigins(t *testing.T) {
	if !frontend.BackendFor("toml").Available {
		t.Skip("TOML parser unavailable in this build")
	}
	options := frontend.DefaultOptions()
	options.TOML = true
	registry, err := parse.WithFrontends(options)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, address, semantics string }{
		{name: "public", address: "https://pypi.org/simple", semantics: report.VersionExactDeclaration},
		{name: "private", address: "https://private.invalid/simple", semantics: report.VersionUnresolved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := "[[source]]\nname='selected'\nurl='" + tc.address + "'\n" +
				"[docs]\nsample={version='==1.2.3',index='selected'}\n"
			docs := document.PrepareAllWithRegistry(t.Context(), []artifact.File{artifact.NewFile("Pipfile", []byte(text), false)}, registry)
			deps := Collect(t.Context(), docs)
			if len(deps.Declarations) != 1 || deps.Declarations[0].Module != "sample" || deps.Declarations[0].VersionSemantics != tc.semantics {
				t.Fatalf("TOML category or index identity lost: %+v", deps)
			}
		})
	}
}

func TestCancelledDeclarationInventoryRemainsIncomplete(t *testing.T) {
	docs := document.PrepareAll(context.Background(), []artifact.File{artifact.NewFile("go.mod", []byte("module example.invalid/demo\nrequire example.invalid/dep v1.2.3\n"), false), artifact.NewFile("requirements.txt", []byte("requests==2.32.3\n"), false)})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := Collect(ctx, docs)
	if len(r.Manifests) != 1 || r.Manifests[0].Status != "cancelled" {
		t.Fatal(r)
	}
}
