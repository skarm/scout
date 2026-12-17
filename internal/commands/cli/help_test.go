package cli_test

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/commands/cli"
)

func TestRootHelp(t *testing.T) {
	var out, diagnostics bytes.Buffer
	if code := cli.Run(context.Background(), []string{"-h"}, &out, &diagnostics); code != 0 || diagnostics.Len() != 0 {
		t.Fatalf("help failed: code=%d diagnostics=%s", code, &diagnostics)
	}

	full := out.String()
	for _, alias := range []string{"--help", "help"} {
		out.Reset()
		if code := cli.Run(context.Background(), []string{alias}, &out, &diagnostics); code != 0 || out.String() != full || diagnostics.Len() != 0 {
			t.Fatalf("help alias %s does not print the full reference", alias)
		}
	}
}

func TestDiscoveryHelpListsEverySelectableKind(t *testing.T) {
	// Pin the public order independently of the selector registry used by both help paths.
	const want = "skill, plugin, mcp-server, lsp-server, command, hook, agent, rule, tool, workflow, channel"
	kindHelp := regexp.MustCompile(`(?m)^  --kind, -k ([^\n]+)$`)

	for _, args := range [][]string{{"--help"}, {"discover", "--help"}} {
		var out, diagnostics bytes.Buffer
		if code := cli.Run(t.Context(), args, &out, &diagnostics); code != 0 {
			t.Fatalf("%v returned %d: %s", args, code, &diagnostics)
		}

		matches := kindHelp.FindAllStringSubmatch(out.String()+diagnostics.String(), -1)
		if len(matches) != 1 || matches[0][1] != strings.ReplaceAll(want, ", ", "|") {
			t.Errorf("%v: expected one --kind list %q, got %q", args, want, matches)
		}
	}
}

func TestFullHelpReportsOutputFailure(t *testing.T) {
	if code := cli.Run(context.Background(), []string{"-h"}, failWriter{}, &bytes.Buffer{}); code != 2 {
		t.Fatalf("help output failure returned %d", code)
	}
}

func TestCommandHelpTopics(t *testing.T) {
	unifiedCLI(t, 2, "help", "doctor", "repository")
	if got := unifiedCLI(t, 0, "help", "scan", "repository"); !bytes.Contains(got, []byte("--files")) {
		t.Fatal("repository topic lacks --files")
	}
	for _, tc := range []struct{ path, syntax string }{
		{"state inspect", "FILE"}, {"config init", ""}, {"completion bash", ""},
	} {
		args := strings.Fields(tc.path)
		want := "scout " + strings.TrimSpace(tc.path+" "+tc.syntax) + "\n"
		for _, invocation := range [][]string{append([]string{"help"}, args...), append(args, "--help")} {
			if got := string(unifiedCLI(t, 0, invocation...)); got != want {
				t.Errorf("%v: got %q, want %q", invocation, got, want)
			}
		}
		unifiedCLI(t, 2, append(append([]string{"help"}, args...), "unknown")...)
	}
}

func TestRejectMalformedOptions(t *testing.T) {
	for _, args := range []string{
		"scan -=oops --show-config",
		"scan -R -= --show-config",
		"rules list -f text",
		"config validate --format markdown",
		"discover --format sarif",
		"scan --checks none --checks none --show-config",
	} {
		unifiedCLI(t, 2, strings.Fields(args)...)
	}
	if len(unifiedCLI(t, 0, "scan", "--show-config", "--", "-=path")) == 0 {
		t.Fatal("did not preserve operand")
	}
}

func TestGeneratorsReportWriteFailure(t *testing.T) {
	for _, cmd := range []string{"generate docs", "generate schema", "generate config-schema", "completion bash", "completion zsh", "completion fish"} {
		t.Run(cmd, func(t *testing.T) {
			var diag bytes.Buffer
			if code := cli.Run(t.Context(), strings.Fields(cmd), failWriter{}, &diag); code != 2 || diag.Len() != 0 {
				t.Fatalf("broken output: code=%d stderr=%s", code, &diag)
			}
		})
	}
}
