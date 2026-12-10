//go:build !coreonly && cgo

package dependencies_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/scantest"
	"github.com/skarm/scout/osv"
	"github.com/skarm/scout/report"
)

func TestPyprojectToolDependencyInventory(t *testing.T) {
	const text = `
[project]
dependencies = ["runtime==1.0"]

[dependency-groups]
dev = ["grouped==1.0"]

[tool.poetry.dependencies]
python = "^3.12"
Poetry_Runtime = "1.2.3"

[tool.poetry.dev-dependencies]
poetry-legacy = "^2.0"

[tool.poetry.group.docs]
optional = true

[tool.poetry.group.docs.dependencies]
poetry-docs = { version = "==3.1.4", extras = ["cli"], optional = true }

[tool.pdm.dev-dependencies]
lint = ["pdm-lint==1.2.3", "pdm-path @ file:///not-opened", "pdm-compact[one, two]@https://example.invalid/pkg.whl", "-e git+https://example.invalid/repo.git@main#egg=PDM_Edit;python_version >= '3.10'"]
test = ["pdm-test>=4", "GIT+https://example.invalid/repo.git@v1#egg=pdm-vcs", "https://example.invalid/dist.tar.gz#egg=pdm-url", "git", 1]

[tool.hatch.envs.default]
dependencies = ["hatch-default==3.2.1"]
[tool.hatch.envs.lint]
template = "default"
extra-dependencies = ["hatch-lint==1.2.3"]
[tool.hatch.envs.lint.overrides]
platform.linux.dependencies = ["hatch-platform==1.0", { value = "hatch-context==2.0" }]
platform.windows.set-extra-dependencies = ["hatch-replaced==1.0"]

[tool.uv]
dev-dependencies = ["uv-legacy==1.2.3"]

[tool.uv.dependency-groups]
dev = { requires-python = ">=3.12" }

[tool.black]
dependencies = ["unrelated==1.2.3"]
`
	s := pyprojectToolScanner(t)
	r, err := s.ScanBytes(t.Context(), "pyproject.toml", []byte(text))
	if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
		t.Fatal(err)
	}
	if err := report.ValidateSealedRun(r.Run); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"runtime": "1.0", "grouped": "1.0",
		"poetry-runtime": "1.2.3", "poetry-legacy": "unresolved", "poetry-docs": "3.1.4",
		"pdm-lint": "1.2.3", "pdm-path": "unresolved", "pdm-test": "unresolved",
		"pdm-edit": "unresolved", "pdm-vcs": "unresolved", "pdm-url": "unresolved", "pdm-compact": "unresolved", "git": "unresolved",
		"hatch-default": "3.2.1", "hatch-lint": "1.2.3", "uv-legacy": "1.2.3",
		"hatch-platform": "unresolved", "hatch-context": "unresolved", "hatch-replaced": "unresolved",
	}
	if len(r.Dependencies.Manifests) != 1 || r.Dependencies.Manifests[0].Status != report.OutcomePartial ||
		len(r.Dependencies.Declarations) != len(want) {
		t.Fatalf("unexpected dependency inventory: %+v", r.Dependencies)
	}
	ids := make(map[string]bool)
	for _, d := range r.Dependencies.Declarations {
		version, ok := want[d.Module]
		if !ok || version != d.DeclaredVersion || ids[d.ID] {
			t.Fatalf("unexpected or repeated declaration: %+v", d)
		}
		wantSemantics := report.VersionExactDeclaration
		if version == "unresolved" {
			wantSemantics = report.VersionUnresolved
		}
		if d.Ecosystem != report.EcosystemPyPI || d.VersionSemantics != wantSemantics || d.Indirect ||
			d.Source.Path != "pyproject.toml" || d.Source.SHA256 != artifact.Hash([]byte(text)) ||
			d.Source.ByteStart != 0 || d.Source.ByteEnd != len(text) || d.Source.SpanSHA256 != d.Source.SHA256 {
			t.Fatalf("declaration semantics or source evidence lost: %+v", d)
		}
		ids[d.ID] = true
		delete(want, d.Module)
	}
}

func TestPyprojectToolDependenciesRequirePublicCoordinatesForOSV(t *testing.T) {
	const (
		poetry = "[tool.poetry.group.test.dependencies]\nsample = "
		pdm    = "[tool.pdm.dev-dependencies]\ntest=['sample==1.2.3']\n"
		hatch  = "[tool.hatch.envs.test]\ndependencies=['sample==1.2.3']\n"
		uv     = "[tool.uv]\ndev-dependencies=['sample==1.2.3']\n"
	)
	s := pyprojectToolScanner(t)
	for _, tc := range []struct {
		name, input string
		exact       bool
	}{
		{"Poetry exact", poetry + "'1.2.3'\n", true},
		{"Poetry implicit PyPI selected", poetry + "{version='1.2.3',source='pypi'}\n", true},
		{"Poetry implicit PyPI and unrelated explicit index", poetry + "{version='1.2.3',source='pypi'}\n[[tool.poetry.source]]\nname='private'\nurl='https://private.invalid/simple'\npriority='explicit'\n", true},
		{"Poetry explicit-only repository pool", poetry + "'1.2.3'\n[[tool.poetry.source]]\nname='pypi'\npriority='explicit'\n", false},
		{"Poetry implicit PyPI disabled", poetry + "{version='1.2.3',source='pypi'}\n[[tool.poetry.source]]\nname='primary'\nurl='https://pypi.org/simple'\n", false},
		{"Poetry explicit public", poetry + "{version='1.2.3',source='public'}\n[[tool.poetry.source]]\nname='public'\nurl='https://pypi.org/simple'\n", true},
		{"Poetry missing source", poetry + "{version='1.2.3',source='missing'}\n", false},
		{"Poetry private", poetry + "{version='1.2.3',source='private'}\n[[tool.poetry.source]]\nname='private'\nurl='https://private.invalid/simple'\n", false},
		{"Poetry conditional", poetry + "{version='1.2.3',python='>=3.12'}\n", false},
		{"Poetry alternatives", poetry + "[{version='1.2.3',python='>=3.12'},{version='2.0',python='<3.12'}]\n", false},
		{"Poetry direct origin", poetry + "{version='1.2.3',git='https://user:PRIVATE_PASSWORD@example.invalid/pkg'}\n", false},
		{"PDM exact", pdm, true},
		{"PDM public index", pdm + "[[tool.pdm.source]]\nname='pypi'\nurl='https://pypi.org/simple/'\n", true},
		{"PDM unnamed index", pdm + "[[tool.pdm.source]]\nurl='https://pypi.org/simple/'\n", false},
		{"PDM private index", pdm + "[[tool.pdm.source]]\nname='private'\nurl='https://private.invalid/simple'\n", false},
		{"PDM resolution override", pdm + "[tool.pdm.resolution.overrides]\nsample='2.0'\n", false},
		{"Hatch exact", hatch, true},
		{"Hatch custom environment", hatch + "type='custom-environment'\n", false},
		{"Hatch inherited redirect", hatch + "[tool.hatch.sources]\nsample='./not-opened'\n", false},
		{"Hatch env index", hatch + "[tool.hatch.envs.default.env-vars]\nPIP_INDEX_URL='https://private.invalid/simple'\n", false},
		{"Hatch unrelated pip setting", hatch + "[tool.hatch.envs.default.env-vars]\nPIP_DISABLE_PIP_VERSION_CHECK='1'\n", true},
		{"Hatch conditional index", hatch + "[tool.hatch.envs.test.overrides]\nplatform.linux.env-vars='PIP_INDEX_URL=https://private.invalid/simple'\n", false},
		{"Hatch conditional extra index", hatch + "[tool.hatch.envs.test.overrides]\nmatrix.context.set-env-vars=[{key='UV_INDEX',value='https://private.invalid/simple'}]\n", false},
		{"Hatch unrelated override", hatch + "[tool.hatch.envs.test.overrides]\nplatform.linux.env-vars='LOG_LEVEL=debug'\n", true},
		{"Hatch uv pip index", hatch + "installer='uv'\n[tool.uv.pip]\nindex-url='https://private.invalid/simple'\n", false},
		{"Hatch uv pip backend", hatch + "installer='uv'\n[tool.uv.pip]\ntorch-backend='cpu'\n", false},
		{"Hatch env extra dependencies", "[tool.hatch.envs.test]\nextra-dependencies=['sample==1.2.3']\n", true},
		{"uv exact", uv, true},
		{"uv project independent of pip backend", uv + "torch-backend='cpu'\n", true},
		{"uv redirected", uv + "[tool.uv.sources]\nsample={path='./not-opened'}\n", false},
		{"uv proxy index", uv + "[[tool.uv.proxy-index]]\nurl='https://private.invalid/simple'\nmatch='https://pypi.org/simple'\n", false},
		{"uv overridden", uv + "override-dependencies=['sample==2.0']\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := s.ScanBytes(t.Context(), "pyproject.toml", []byte(tc.input))
			if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
				t.Fatal(err)
			}
			if err := report.ValidateSealedRun(r.Run); err != nil {
				t.Fatal(err)
			}
			if len(r.Dependencies.Declarations) != 1 || len(r.Vulnerabilities.Queries) != 1 || len(r.Dependencies.Manifests) != 1 {
				t.Fatalf("dependency or query status lost: %+v %+v", r.Dependencies, r.Vulnerabilities)
			}
			d := r.Dependencies.Declarations[0]
			q := r.Vulnerabilities.Queries[0]
			if tc.exact {
				if d.Module != "sample" || d.VersionSemantics != report.VersionExactDeclaration || q.Version != "1.2.3" ||
					len(r.Vulnerabilities.Matches) != 1 {
					t.Fatalf("exact public dependency not checked: %+v %+v", d, r.Vulnerabilities)
				}
			} else if d.Module != "sample" || d.VersionSemantics != report.VersionUnresolved || q.Status != "unresolved_version" ||
				r.Dependencies.Manifests[0].Status != report.OutcomePartial || len(r.Vulnerabilities.Matches) != 0 {
				t.Fatalf("uncertain origin reported as exact: %+v %+v", r.Dependencies, r.Vulnerabilities)
			}
			declarations, err := json.Marshal(r.Dependencies)
			if err != nil || strings.Contains(string(declarations), "PRIVATE_PASSWORD") {
				t.Fatalf("dependency report leaked raw coordinates or failed to encode: %v", err)
			}
		})
	}
}

func TestPyprojectPoetryDirectOriginsRemainUnresolvedAcrossTables(t *testing.T) {
	s := pyprojectToolScanner(t)
	for _, text := range []string{
		"[project]\ndependencies=['sample==1.2.3']\n[tool.poetry.dependencies]\nsample={git='https://example.invalid/sample.git'}\n",
		"[project]\ndependencies=['sample @ https://example.invalid/sample.whl']\n[tool.poetry.dependencies]\nsample='1.2.3'\n",
		"[dependency-groups]\ntest=['sample==1.2.3']\n[tool.poetry.group.test.dependencies]\nsample=[{path='./local-sample'}]\n",
		"[project]\ndependencies=['sample==1.2.3']\n[tool.poetry.dependencies]\nsample={version='1.2.3',source='missing'}\n",
		"[project]\ndependencies=['sample @ git+https://example.invalid/sample.git']\n[tool.poetry.dependencies]\nsample={version='1.2.3',source='pypi'}\n",
		"[project]\ndependencies=['sample[one, two] @ git+https://example.invalid/sample.git']\n[tool.poetry.dependencies]\nsample={version='1.2.3',source='pypi'}\n",
		"[project]\ndependencies=['sample [one]@git+https://example.invalid/sample.git']\n[tool.poetry.dependencies]\nsample={version='1.2.3',source='pypi'}\n",
		"[dependency-groups]\ntest=['sample @ git+https://example.invalid/sample.git']\n[tool.poetry.group.test.dependencies]\nsample={version='1.2.3',source='pypi'}\n",
	} {
		r, err := s.ScanBytes(t.Context(), "pyproject.toml", []byte(text))
		if !errors.Is(err, scantest.ErrIncomplete) || len(r.Dependencies.Declarations) != 2 || len(r.Vulnerabilities.Matches) != 0 {
			t.Fatalf("direct origin or coverage lost: %+v %+v (%v)", r.Dependencies, r.Vulnerabilities, err)
		}
		for _, d := range r.Dependencies.Declarations {
			if d.Module != "sample" || d.VersionSemantics != report.VersionUnresolved {
				t.Fatalf("direct origin promoted a package to public PyPI: %+v", d)
			}
		}
	}
}

func TestPyprojectPoetryExplicitSourceSeparatesDirectOrigin(t *testing.T) {
	s := pyprojectToolScanner(t)
	const text = "[tool.poetry.dependencies]\nsample={git='https://example.invalid/sample.git'}\n" +
		"[tool.poetry.group.test.dependencies]\nsample={version='1.2.3',source='pypi'}\n"
	r, err := s.ScanBytes(t.Context(), "pyproject.toml", []byte(text))
	if !errors.Is(err, scantest.ErrIncomplete) || len(r.Dependencies.Declarations) != 2 || len(r.Vulnerabilities.Matches) != 1 ||
		r.Dependencies.Declarations[0].VersionSemantics != report.VersionUnresolved ||
		r.Dependencies.Declarations[1].VersionSemantics != report.VersionExactDeclaration {
		t.Fatalf("explicit public pin and direct origin were conflated: %+v %+v (%v)", r.Dependencies, r.Vulnerabilities, err)
	}
}

func TestPyprojectRuntimeOverridesDoNotChangeBuildRequirement(t *testing.T) {
	s := pyprojectToolScanner(t)
	for _, runtime := range []string{
		"[tool.poetry.dependencies]\nsample={git='https://example.invalid/sample.git'}\n",
		"[tool.uv]\ndev-dependencies=['sample==1.2.3']\noverride-dependencies=['sample==2.0']\n",
		"[tool.uv]\ndev-dependencies=['sample==1.2.3']\nconstraint-dependencies=['sample<2.0']\n",
	} {
		text := "[build-system]\nrequires=['sample==1.2.3']\n" + runtime
		r, err := s.ScanBytes(t.Context(), "pyproject.toml", []byte(text))
		if !errors.Is(err, scantest.ErrIncomplete) || len(r.Dependencies.Declarations) != 2 || len(r.Vulnerabilities.Matches) != 1 ||
			r.Dependencies.Declarations[0].VersionSemantics != report.VersionExactDeclaration ||
			r.Dependencies.Declarations[1].VersionSemantics != report.VersionUnresolved {
			t.Fatalf("build requirement inherited project overrides: %+v %+v (%v)", r.Dependencies, r.Vulnerabilities, err)
		}
	}
}

func TestPyprojectToolInvalidPackageNamesArePartial(t *testing.T) {
	s := pyprojectToolScanner(t)
	const text = "[tool.poetry.group.test.dependencies]\n'group/sample'='1.2.3'\n'sample-'='1.2.3'\nsample='1.2.3'\n"
	r, err := s.ScanBytes(t.Context(), "pyproject.toml", []byte(text))
	if !errors.Is(err, scantest.ErrIncomplete) || len(r.Dependencies.Manifests) != 1 ||
		r.Dependencies.Manifests[0].Status != report.OutcomePartial || len(r.Dependencies.Declarations) != 1 ||
		r.Dependencies.Declarations[0].Module != "sample" || len(r.Vulnerabilities.Matches) != 1 {
		t.Fatalf("malformed package names affected valid advisory coordinates: %+v %+v (%v)", r.Dependencies, r.Vulnerabilities, err)
	}
}

func pyprojectToolScanner(t *testing.T) *scantest.Scanner {
	t.Helper()

	config := scantest.DefaultConfig()
	config.Scanner.Checks.TOML = true
	options := osv.DefaultOptions()
	options.Enabled = true

	var err error
	options.Offline, err = json.Marshal(osv.Cache{Version: 1, QueriedAt: time.Now().UTC(), Records: []osv.Record{{
		Ecosystem: report.EcosystemPyPI, Name: "sample", Version: "1.2.3", Vulnerabilities: []osv.ID{{ID: "GHSA-fixture-only"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}

	config.Scanner.Vulnerabilities = &options
	s, err := scantest.New(config, t)
	if err != nil {
		t.Fatal(err)
	}

	return s
}
