package sourcepolicy_test

import (
	"testing"

	"github.com/skarm/scout/internal/analysis/sourcepolicy"
	"github.com/skarm/scout/report"
)

func TestLiteralPackageSources(t *testing.T) {
	for _, tc := range []struct {
		value, ecosystem string
		want             bool
	}{
		{"https://registry.npmjs.org/package", report.EcosystemNPM, true},
		{"https://registry.npmjs.org/package", report.EcosystemPyPI, false},
		{"https://pypi.org/simple", report.EcosystemPyPI, true},
		{"https://files.pythonhosted.org/packages/example", report.EcosystemPyPI, true},
		{"http://pypi.org/simple", report.EcosystemPyPI, false},
		{"https://pypi.org.invalid/simple", report.EcosystemPyPI, false},
		{"https://user@pypi.org/simple", report.EcosystemPyPI, false},
		{"https://pypi.org/simple?source=other", report.EcosystemPyPI, false},
		{"https://pypi.org/simple#fragment", report.EcosystemPyPI, false},
		{"sparse+https://index.crates.io/", "cargo", true},
		{"https://github.com/rust-lang/crates.io-index", "cargo", true},
		{"https://github.com/example/crates.io-index", "cargo", false},
	} {
		if got := sourcepolicy.ShellDefault(tc.value, tc.ecosystem); got != tc.want {
			t.Errorf("ShellDefault(%q, %q) = %t, want %t", tc.value, tc.ecosystem, got, tc.want)
		}
	}
}
