package agentconfig_test

import (
	"testing"

	"github.com/skarm/scout/internal/agentconfig"
)

func TestQwenExtensionOperand(t *testing.T) {
	for input, want := range map[string]string{
		"${extensionPath}/bin/server":                        "bin/server",
		"${CLAUDE_PLUGIN_ROOT}${/}bin${pathSeparator}server": "bin/server",
		"${extensionPath}/${other}":                          "",
		"prefix/${extensionPath}/bin":                        "",
		"${extensionPath}server":                             "",
	} {
		got, ok := agentconfig.QwenExtensionOperand(input)
		if ok != (want != "") || ok && got != want {
			t.Errorf("%q resolved to %q, %t", input, got, ok)
		}
	}
}

func BenchmarkQwenExtensionOperand(b *testing.B) {
	for name, input := range map[string]string{
		"literal":   "${extensionPath}/bin/server",
		"variables": "${extensionPath}${/}bin${pathSeparator}server",
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if path, ok := agentconfig.QwenExtensionOperand(input); !ok || path != "bin/server" {
					b.Fatal(path)
				}
			}
		})
	}
}
