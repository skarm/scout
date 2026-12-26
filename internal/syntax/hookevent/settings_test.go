package hookevent_test

import (
	"testing"

	"github.com/skarm/scout/internal/syntax/hookevent"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/report"
)

func TestEventNamesAreHostSpecific(t *testing.T) {
	for host, own := range map[string]string{
		report.HostGeminiCLI: "BeforeTool",
		report.HostGrokCLI:   "beforeShellExecution",
		report.HostQwenCode:  "TodoCompleted",
	} {
		for _, event := range []string{"BeforeTool", "beforeShellExecution", "TodoCompleted", "SessionStart", "sessionstart"} {
			want := event == own || event == "SessionStart"
			if got := hookevent.ForHost(host, event); got != want {
				t.Errorf("ForHost(%q, %q) = %t, want %t", host, event, got, want)
			}
		}
	}
}

func TestCommandSettingsRequiresClosedCommandGroups(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  bool
	}{
		{`{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"echo ok"}]}]}}`, true},
		{`{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"echo ok"}]}]},"env":{}}`, false},
		{`{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"echo ok"}]}]}}`, false},
		{`{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"echo ok"},{"type":"command","command":"  "}]}]}}`, false},
		{`{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"echo\u0000ok"}]}]}}`, false},
		{`{"hooks":{"Unknown":[{"hooks":[{"type":"command","command":"echo ok"}]}]}}`, false},
		{`{"hooks":{"PreToolUse":[]}}`, false},
	} {
		root, err := jsonconfig.Parse(t.Context(), tc.input)
		if err != nil {
			t.Fatal(err)
		}
		if got := hookevent.CommandSettings(root); got != tc.want {
			t.Errorf("CommandSettings(%s) = %t, want %t", tc.input, got, tc.want)
		}
	}
}
