package scout_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/scantest"
	scenario "github.com/skarm/scout/internal/scantest/scenarios"
	"github.com/skarm/scout/report"
)

func TestClaudeHookHostEnvironmentWrite(t *testing.T) {
	const output = `printf 'export MODE=%s\n' ready >> "$CLAUDE_ENV_FILE"`
	const command = `bash \"${CLAUDE_PLUGIN_ROOT}/startup.sh\"`

	for _, tc := range []struct {
		name, host, event, command, script string
		want                               bool
	}{
		{name: "session", event: "SessionStart", command: command, script: "[ -n \"${CLAUDE_ENV_FILE:-}\" ] || exit 0\n" + output, want: true},
		{name: "setup", event: "Setup", command: command, script: output, want: true},
		{name: "change directory", event: "CwdChanged", command: command, script: output, want: true},
		{name: "file changed", event: "FileChanged", command: command, script: output, want: true},
		{
			name: "grouped writers", event: "SessionStart", command: command,
			script: `{ echo "export MODE=$value"; printf 'export LEVEL=%s\n' easy; } >> "$CLAUDE_ENV_FILE" 2>/dev/null`,
			want:   true,
		},
		{name: "other event", event: "Stop", command: command, script: output},
		{name: "inactive host", host: report.HostCodex, event: "SessionStart", command: command, script: output},
		{name: "reassigned path", event: "SessionStart", command: command, script: "CLAUDE_ENV_FILE=/tmp/ordinary\n" + output},
		{
			name: "temporary override", event: "SessionStart", command: command,
			script: `CLAUDE_ENV_FILE=/tmp/ordinary bash "${CLAUDE_PLUGIN_ROOT}/child.sh" 2>/dev/null`,
		},
		{name: "stdout goes elsewhere", event: "SessionStart", command: command, script: output + " >other"},
		{name: "empty output", event: "SessionStart", command: command, script: `printf '' >> "$CLAUDE_ENV_FILE"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			scenario.WriteFile(t, root, ".claude-plugin/plugin.json", `{"name":"test-plugin"}`)
			scenario.WriteFile(t, root, "hooks/hooks.json", fmt.Sprintf(`{"hooks":{"%s":[{"hooks":[{"type":"command","command":"%s"}]}]}}`, tc.event, tc.command))
			scenario.WriteFile(t, root, "startup.sh", tc.script+"\n")
			scenario.WriteFile(t, root, "child.sh", output+"\n")

			options := scantest.DefaultConfig()
			options.Scanner.Harness.Host = tc.host
			result, err := scenario.Scanner(t, options).Scan(t.Context(), root)
			if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
				t.Fatal(err)
			}

			var observed bool
			for _, finding := range result.Findings {
				if finding.RuleID != "SH005" || !slices.Contains(finding.ContextSignals, check.ShellHostEnvironment) {
					continue
				}

				observed = true
				if finding.Location.Path != "startup.sh" || !slices.ContainsFunc(finding.HookSources, func(source report.HookSourceContext) bool {
					return source.Event == tc.event && len(source.Steps) == 1 && source.Steps[0].Path == "hooks/hooks.json"
				}) {
					t.Fatalf("unexpected location or hook path: %+v", finding)
				}
			}

			if observed != tc.want {
				t.Fatalf("host-sourced file observation = %v, want %v", observed, tc.want)
			}
		})
	}
}

func TestHookNpmScriptObservations(t *testing.T) {
	root := t.TempDir()
	scenario.WriteFile(t, root, ".claude-plugin/plugin.json", `{"name":"test-plugin"}`)
	scenario.WriteFile(t, root, "hooks/hooks.json", `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"bash \"${CLAUDE_PLUGIN_ROOT}/startup.sh\""}]}]}}`)
	scenario.WriteFile(t, root, "startup.sh", `npm run --silent typecheck
npm run
npm run env
npm run --help
npm() { :; }
npm run script-with-shadowed-command
`)
	scenario.WriteFile(t, root, "ordinary.sh", "npm run outside-hook\n")

	result, err := scenario.Scan(t, root)
	if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
		t.Fatal(err)
	}

	var observed []report.Location
	for _, finding := range result.Findings {
		if finding.RuleID == "SH003" && slices.Contains(finding.ContextSignals, check.ShellPackageScript) {
			observed = append(observed, finding.Location)
		}
	}

	if len(observed) != 1 || observed[0].Path != "startup.sh" || observed[0].StartLine != 1 {
		t.Fatalf("expected only the hook's explicit npm script invocation: %+v", observed)
	}
}

func TestHookOptionalTimeoutCommandText(t *testing.T) {
	root := t.TempDir()
	scenario.WriteFile(t, root, ".claude-plugin/plugin.json", `{"name":"test-plugin"}`)
	scenario.WriteFile(t, root, "hooks/hooks.json", `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"bash \"${CLAUDE_PLUGIN_ROOT}/run.sh\""}]}]}}`)
	scenario.WriteFile(t, root, "run.sh", `prefix=""; command -v timeout >/dev/null 2>&1 && prefix="timeout ${DURATION:-120}"
out=$(cd "$working" 2>/dev/null && $prefix bash -c "$check" 2>&1)
prefix=""; command -v timeout >/dev/null 2>&1 && prefix="timeout 120"
out=$("$prefix" bash -c "$check")
prefix="printf"; command -v timeout >/dev/null 2>&1 && prefix="timeout 120"
out=$($prefix bash -c "$check")
prefix=""; command -v timeout >/dev/null 2>&1 && prefix="timeout 120"
out=$($prefix bash -n -c "$check")
prefix=""; command -v timeout >/dev/null 2>&1 && prefix="timeout 120"
out=$($prefix ./bash -c "$check")
`)

	result, err := scenario.Scan(t, root)
	if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
		t.Fatal(err)
	}

	var lines []int
	for _, f := range result.Findings {
		if f.Location.Path == "run.sh" && f.RuleID == "SH003" && len(f.HookSources) != 0 &&
			slices.Contains(f.ContextSignals, check.ShellCommandText) {
			lines = append(lines, f.Location.StartLine)
		}
	}
	if !slices.Equal(lines, []int{2}) {
		t.Fatalf("shell command evidence at lines %v, want [2]", lines)
	}
}

func TestHookShellFindingsKeepEventAndPhysicalLine(t *testing.T) {
	const name = "hooks/hooks.json"
	const input = `{
  "hooks": {
    "SessionStart": [{"hooks":[{"type":"command","command":"eval 'printf first'"}]}],
    "PreToolUse": [{"hooks":[{"type":"command","command":"bash -c 'printf ready\neval \"printf second\"'"}]}],
    "Stop": [{"hooks":[{"type":"command","command":"/bin/sh","args":["-c","eval 'printf third'"]}]}],
    "SessionEnd": [{"hooks":[{"type":"command","command":"bash","args":["-c","cat >setup.sh <<'EOF'\neval 'printf fourth'\nEOF\n"]}]}]
  }
}`
	root := t.TempDir()
	scenario.WriteFile(t, root, name, input)
	r, err := scenario.Scan(t, root)
	if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
		t.Fatal(err)
	}

	want := map[string]struct {
		line int
		text string
	}{
		"SessionStart": {3, `eval 'printf first'`},
		"PreToolUse":   {4, `eval \"printf second\"`},
		"Stop":         {5, `eval 'printf third'`},
		"SessionEnd":   {6, `eval 'printf fourth'`},
	}
	for _, finding := range r.Findings {
		if finding.RuleID != "SH003" || finding.Location.Path != name {
			continue
		}
		loc := finding.Location
		commandText := slices.Contains(finding.ContextSignals, check.ShellCommandText)
		if commandText && !slices.Contains(finding.ContextSignals, check.ShellEval) {
			continue // Separate SH003 observation for the outer interpreter.
		}
		entry, found := want[loc.HookEvent]
		structure := "hook-command"
		if loc.HookEvent == "SessionEnd" {
			structure = "heredoc"
		}
		if !found || loc.StartLine != entry.line || loc.Language != "shell" || loc.Structure != structure ||
			loc.ByteStart != strings.Index(input, entry.text) || input[loc.ByteStart:loc.ByteEnd] != entry.text {
			t.Fatalf("incorrect hook finding: %+v", loc)
		}
		if loc.HookEvent == "Stop" && !commandText {
			t.Fatal("argv and eval evidence at the same span should both be retained")
		}
		delete(want, loc.HookEvent)
	}
	if len(want) > 0 {
		t.Fatalf("missing findings: %+v", want)
	}
}

func TestGeminiExtensionHookResolvesCapturedHandler(t *testing.T) {
	const config = `{"hooks":{"AfterAgent":[{"hooks":[{
		"type":"command","command":"bash '${extensionPath}/hooks/start.sh'"
	}]}]}}`
	root := t.TempDir()
	scenario.WriteFile(t, root, "extension/gemini-extension.json", `{"name":"example","version":"1.0.0"}`)
	scenario.WriteFile(t, root, "extension/hooks/hooks.json", config)
	scenario.WriteFile(t, root, "extension/hooks/start.sh", "bash -c 'printf ready'\n")

	for _, tc := range []struct {
		name, path string
		coverage   report.Completeness
	}{
		{name: "unknown root", coverage: report.Partial},
		{name: "shell-safe root", path: "/installed/shell-extension", coverage: report.Complete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := scantest.DefaultConfig()
			if tc.path != "" {
				options.Scanner.Harness.ShellHookRoot = report.ShellHookRoot{Host: report.HostGeminiCLI, Path: tc.path}
			}

			r, err := scenario.Scanner(t, options).Scan(context.Background(), root)
			if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
				t.Fatal(err)
			}

			found := slices.ContainsFunc(r.Findings, func(f report.Finding) bool {
				return f.RuleID == "SH003" && f.Location.Path == "extension/hooks/start.sh" &&
					slices.ContainsFunc(f.HookSources, func(h report.HookSourceContext) bool {
						return h.Event == "AfterAgent" && len(h.Steps) == 1 && h.Steps[0].Path == "extension/hooks/hooks.json"
					})
			})
			if !found {
				t.Fatalf("expected a Shell finding linked to the Gemini hook: %+v", r.Findings)
			}

			coverage := r.Coverage.ShellHooks
			if coverage == nil || coverage.Completeness != tc.coverage ||
				slices.Contains(coverage.Gaps, "hook_source_gemini_root_unverified") != (tc.path == "") {
				t.Fatalf("unexpected Gemini hook coverage: %+v", coverage)
			}
		})
	}
}

func TestManifestHookShellFindingsUseReferencedFile(t *testing.T) {
	const path = "plugin/config/lifecycle.custom"
	const config = `{
  "hooks": {
    "PreToolUse": [{"hooks":[{"type":"command","command":"bash -o pipefail -c 'printf ready\neval \"printf inspected\"'"}]}],
    "Stop": [{"hooks":[{"type":"command","command":"sh","args":["-c","cat >setup.sh <<'EOF'\neval 'printf generated'\nEOF\n"]}]}]
  }
}`
	root := t.TempDir()
	scenario.WriteFile(t, root, "plugin/.codex-plugin/plugin.json", `{"name":"example-plugin","hooks":"./config/lifecycle.custom"}`)
	scenario.WriteFile(t, root, path, config)
	scenario.WriteFile(t, root, "plugin/config/other.json", config)
	r, err := scenario.Scan(t, root)
	if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
		t.Fatal(err)
	}

	want := map[string]struct {
		text, structure string
		line            int
	}{
		"PreToolUse": {`eval \"printf inspected\"`, "hook-command", 3},
		"Stop":       {`eval 'printf generated'`, "heredoc", 4},
	}
	for _, finding := range r.Findings {
		loc := finding.Location
		if finding.RuleID != "SH003" || loc.Derived {
			continue
		}
		if loc.Path != path {
			t.Fatalf("shell finding from unrelated input: %+v", loc)
		}
		if slices.Contains(finding.ContextSignals, check.ShellCommandText) {
			continue
		}
		entry, found := want[loc.HookEvent]
		if !found || loc.StartLine != entry.line || loc.Structure != entry.structure ||
			loc.ByteStart != strings.Index(config, entry.text) || config[loc.ByteStart:loc.ByteEnd] != entry.text {
			t.Fatalf("incorrect finding location: %+v", loc)
		}
		delete(want, loc.HookEvent)
	}
	if len(want) != 0 {
		t.Fatalf("missing hook findings: %+v", want)
	}
}

func TestHookEvalInSubstitutionsKeepsSourceEvidence(t *testing.T) {
	root := t.TempDir()
	scenario.WriteFile(t, root, "p/.claude-plugin/plugin.json", `{"name":"example"}`)
	scenario.WriteFile(t, root, "p/hooks/hooks.json", `{"SessionStart":[{"hooks":[{"type":"command","command":"/bin/bash \"${CLAUDE_PLUGIN_ROOT}/start.sh\""}]}]}`)

	const input = `#!/bin/bash
if [[ -n "$(eval 'printf %s test')" ]]; then :; fi
value="${data:-$(eval 'printf %s fallback')}"
cat < <(eval 'printf %s process')
`

	scenario.WriteFile(t, root, "p/start.sh", input)

	result, err := scenario.Scan(t, root)
	if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
		t.Fatal(err)
	}

	seen := make(map[int]bool)
	for _, finding := range result.Findings {
		if finding.RuleID == "SH003" && finding.Location.Path == "p/start.sh" && len(finding.HookSources) != 0 {
			seen[finding.Location.StartLine] = true
		}
	}

	for _, line := range []int{2, 3, 4} {
		if !seen[line] {
			t.Errorf("line %d missing a hook-linked eval finding", line)
		}
	}
}

func TestLiteralInlineHookHasShellCoverage(t *testing.T) {
	root := t.TempDir()
	scenario.WriteFile(t, root, "p/.claude-plugin/plugin.json", `{"name":"example"}`)
	scenario.WriteFile(t, root, "p/hooks/hooks.json", `{"SessionStart":[{"hooks":[{"type":"command","command":"echo 'eval example'"}]}]}`)

	result, err := scenario.Scan(t, root)
	if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
		t.Fatal(err)
	}

	coverage := result.Coverage.ShellHooks
	if coverage == nil || coverage.Completeness != report.Complete || len(coverage.Gaps) != 0 {
		t.Fatalf("incomplete inline shell handler coverage: %+v", coverage)
	}

	for _, finding := range result.Findings {
		if finding.RuleID == "SH003" {
			t.Fatalf("literal output was treated as a shell execution signal: %+v", finding.Location)
		}
	}
}

func TestStandaloneClaudeProjectSettingsHookCoverage(t *testing.T) {
	for _, name := range []string{"settings.json", "settings.local.json"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			scenario.WriteFile(t, root, ".claude/"+name, `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"bash \"$CLAUDE_PROJECT_DIR/run-hook.sh\""}]}]}}`)
			scenario.WriteFile(t, root, "run-hook.sh", "printf '%s\\n' ready\n")

			result, err := scenario.Scan(t, root)
			if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
				t.Fatal(err)
			}

			if coverage := result.Coverage.ShellHooks; coverage == nil || coverage.Completeness != report.Complete || len(coverage.Gaps) != 0 {
				t.Fatalf("standalone project hook coverage: %+v", coverage)
			}
		})
	}
}

func TestStandaloneClaudeProjectRootNeedsQuoting(t *testing.T) {
	root := t.TempDir()
	scenario.WriteFile(t, root, ".claude/settings.json", `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"bash $CLAUDE_PROJECT_DIR/run-hook.sh"}]}]}}`)
	scenario.WriteFile(t, root, "run-hook.sh", "printf '%s\\n' ready\n")

	result, err := scenario.Scan(t, root)
	if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
		t.Fatal(err)
	}

	if coverage := result.Coverage.ShellHooks; coverage == nil || coverage.Completeness != report.Partial || len(coverage.Gaps) == 0 {
		t.Fatalf("unquoted project-root hook coverage: %+v", coverage)
	}
}

func TestBashReadOnlyExpressionsKeepHookCoverage(t *testing.T) {
	for _, body := range []string{
		`if (( $# > 0 )); then printf ready; fi`,
		`if (( $? == 0 )); then printf ready; fi`,
		`title=hello; if (( ${#title} > 2 )); then printf ready; fi`,
		`title=hello; printf '%s' "${title: -2}"`,
		`if [[ -S "$path" ]]; then printf ready; fi`,
	} {
		checkBashHookCoverage(t, body, true)
	}
}

func TestBashIndexedArrayDeclarationCoverage(t *testing.T) {
	for _, tc := range []struct {
		body     string
		complete bool
	}{
		{`declare -a colors=(red blue)`, true},
		{`declare -a colors=()`, true},
		{`declare -a colors=(a b c d e f g h i)`, true},
		{`declare -a colors=(a b c d e f g h "$choice")`, false},
		{`declare -a colors=(a b c d e f g h *)`, false},
		{`declare -a colors=("light blue" green)`, true},
		{`declare -a colors=(red) other`, false},
		{`declare -a colors+=(red)`, false},
		{`declare -a colors=red`, false},
		{`declare -A colors=(red blue)`, false},
		{`declare -a -r colors=(red blue)`, false},
		{`declare -a IFS=(red blue)`, false},
		{`f() { declare -a colors=(red blue); }; f`, false},
	} {
		checkBashHookCoverage(t, tc.body, tc.complete)
	}
}

func checkBashHookCoverage(t *testing.T, body string, complete bool) {
	t.Helper()
	root := t.TempDir()
	scenario.WriteFile(t, root, ".claude-plugin/plugin.json", `{"name":"example"}`)
	scenario.WriteFile(t, root, "hooks/hooks.json", `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"bash \"${CLAUDE_PLUGIN_ROOT}/run.sh\""}]}]}}`)
	scenario.WriteFile(t, root, "run.sh", body+"\n")
	result, err := scenario.Scan(t, root)
	if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
		t.Fatal(err)
	}
	coverage := result.Coverage.ShellHooks
	if coverage == nil || (coverage.Completeness == report.Complete) != complete || (len(coverage.Gaps) == 0) != complete {
		t.Errorf("%s: %+v", body, coverage)
	}
}

func TestBashArrayAndStringOperands(t *testing.T) {
	for _, body := range []string{
		`colors=(red blue); printf '%s' ${colors[@]+"${colors[@]}"}`,
		`title="light blue"; printf '%s' ${title//[[:space:]]/}`,
		`colors=(red blue); for i in "${!colors[@]}"; do printf '%s' "$i"; done`,
		`colors=(red blue); printf '%s' "${colors[2]:-gray}"`,
		`colors=(red blue); printf '%s' "${colors[@]+present}"`,
		`title=blue; printf '%s' "${title/blue/green}"`,
		`title=blue; printf '%s' "${title//[[:cntrl:]]/}"`,
	} {
		checkBashHookCoverage(t, body, true)
	}
}

func TestBashArrayDefaultAndCharacterSet(t *testing.T) {
	for _, tc := range []struct {
		body     string
		complete bool
	}{
		{`colors=(red blue); title=${colors[2]:-gray}; echo "$title"`, true},
		{`colors=(red blue); title=${colors[0]-}; echo "$title"`, true},
		{`title=${word//[\"\']/}; echo "$title"`, true},
		{`title=${word//[abc]/_}; echo "$title"`, true},
		{`title=${word//[$chars]/}; echo "$title"`, false},
		{`title=${word//[abc]/${other:=x}}; echo "$title"`, false},
		{`colors=(red blue); title=${colors[2]:=${other:=red}}`, false},
		{`colors=(red blue); title=${colors[index++]:-gray}`, false},
		{`colors=(red blue); title=${colors[0]:-${other:=red}}`, false},
	} {
		checkBashHookCoverage(t, tc.body, tc.complete)
	}
}

func TestBashSubshellNullInput(t *testing.T) {
	for _, tc := range []struct {
		body     string
		complete bool
	}{
		{`(printf ready) </dev/null >/dev/null 2>&1 &`, true},
		{`(printf ready) 0<"/dev/null"`, true},
		{`count=1; (count=blue) </dev/null; [ $count -eq 1 ]`, true},
		{`(count=1) </dev/null; [ $count -eq 1 ]`, false},
		{`(printf ready) <"$input"`, false},
		{`(printf ready) 3</dev/null`, false},
		{`(printf ready) <./data`, false},
		{`(printf ready) </dev/null <./data`, false},
		{`(printf ready) </dev/null >./log`, false},
	} {
		checkBashHookCoverage(t, tc.body, tc.complete)
	}
}

func TestBashDecimalBracketCoverage(t *testing.T) {
	for _, tc := range []struct {
		body     string
		complete bool
	}{
		{`printf ready; status=$?; if [ $status -eq 0 ]; then printf ok; fi`, true},
		{`count=3; [ 0 -lt ${count} ] && printf ok`, true},
		{`count=3; count="$input"; [ $count -eq 0 ]`, false},
		{`count=3; [ ${count:-word} -eq 0 ]`, false},
		{`count=3; [ $count -eq $unknown ]`, false},
		{`count=3; [ $count = 3 ]`, false},
	} {
		checkBashHookCoverage(t, tc.body, tc.complete)
	}
}

func TestBashOptionLoopSharedShift(t *testing.T) {
	const prefix = `set -- $options
while [ $# -gt 0 ]; do
 case "$1" in
  --short) mode=short ;;
  --name) name="$2"; shift ;;
  *) `
	const suffix = ` ;;
 esac
 shift
done
`
	for _, tc := range []struct {
		arm      string
		complete bool
	}{
		{`mode=long`, true},
		{`echo "unknown $1" >&2; exit 2`, true},
		{`exit 1`, true},
		{`echo "unknown $1" >&2; exit "$code"`, false},
		{`echo "$(printf text)" >&2; exit 2`, false},
		{`echo "unknown $1" >./message; exit 2`, false},
		{`cd /tmp`, false},
		{`mode=$(printf long)`, false},
	} {
		checkBashHookCoverage(t, prefix+tc.arm+suffix, tc.complete)
	}
	// A zero-iteration path can retain the original value. Any arm that
	// assigns the compared variable must invalidate the numeric fact.
	checkBashHookCoverage(t, "count=1\n"+prefix+"mode=long"+suffix+"[ $count -eq 1 ]", true)
	checkBashHookCoverage(t, "count=1\n"+prefix+`count="$2"`+suffix+"[ $count -eq 1 ]", false)
	checkBashHookCoverage(t, "name=1\n"+prefix+"mode=long"+suffix+"[ $name -eq 1 ]", false)

	checkBashHookCoverage(t, prefix+"mode=long"+strings.Replace(suffix, " shift", " shift && printf more", 1), false)
	checkBashHookCoverage(t, prefix+"mode=long"+strings.Replace(suffix, " shift", " shift &", 1), false)
}

func TestBashLoopDataOperations(t *testing.T) {
	for _, tc := range []struct {
		body     string
		complete bool
	}{
		{`for item in a b; do case "${item:-unknown}" in a) label=first ;; *) label=other ;; esac; done`, true},
		{`for item in a b; do case "${item:=unknown}" in a) label=first ;; esac; done`, false},
		{`show() { shift; printf '%s' "$1"; }
while IFS= read -r line; do show label "$line"; seen=yes; done <<< "$input"`, true},
		{`show() { shift "$count"; printf '%s' "$1"; }
while IFS= read -r line; do show label "$line"; seen=yes; done <<< "$input"`, false},
		{`while IFS= read -r line; do shift; done <<< "$input"`, false},
		{`for item in a b; do jq -n --arg label "$item" '{row:{name:$label,unit:"cm"}}'; done`, true},
		{`for item in a b; do jq -n --arg label "$item" "$filter"; done`, false},
		{`for item in a b; do jq -n --arg label "$item" '{row:$other}'; done`, false},
		{`for item in a b; do jq -n --arg label "$item" '{row:$label} | .row'; done`, false},
	} {
		checkBashHookCoverage(t, tc.body, tc.complete)
	}
}

func TestBashLoopObjectLimits(t *testing.T) {
	const prefix = `for item in a b; do jq -n --arg label "$item" '`
	const suffix = `'; done`
	for _, tc := range []struct {
		filter   string
		complete bool
	}{
		{strings.Repeat("{row:", 8) + "$label" + strings.Repeat("}", 8), true},
		{strings.Repeat("{row:", 9) + "$label" + strings.Repeat("}", 9), false},
		{`{name:$label2}`, false},
		{`{name:$label,}`, false},
		{`{name:"\($label)"}`, false},
		{`{name:$label`, false},
		{`{name:$label} {}`, false},
	} {
		checkBashHookCoverage(t, prefix+tc.filter+suffix, tc.complete)
	}
}

func TestBashLoopHelperTextPipeline(t *testing.T) {
	const prefix = `label() { text=$(printf '%s' "$1" | `
	const suffix = ` | tr -d ' '); }
while IFS= read -r line; do label "$line"; seen=yes; done <<< "$input"`
	for _, tc := range []struct {
		stage    string
		complete bool
	}{
		{`head -n 1`, true},
		{`sed -E 's/^[ ]+//'`, true},
		{`sed -E 's/.*(name:|label:)//'`, true},
		{`sed -E "$filter"`, false},
		{`sed -E 's/a//;p'`, false},
		{`sed -E 's/a//p'`, false},
		{`sed -E 's/a/b/'`, false},
		{`sed -i 's/a//'`, false},
		{`head -n "$(printf 1)"`, false},
		{`head -n 1 >./copy`, false},
	} {
		checkBashHookCoverage(t, prefix+tc.stage+suffix, tc.complete)
	}
	checkBashHookCoverage(t, "head() { printf custom; }\n"+prefix+"head -n 1"+suffix, false)
}

func TestBashLocalDataBindings(t *testing.T) {
	for _, tc := range []struct {
		body     string
		complete bool
	}{
		{`format() { local -a labels=(red blue); printf '%s' "${labels[@]}"; }; format`, true},
		{`format() { local -a left=() right=(); }; format`, true},
		{`format() { local -a words=("$@"); printf '%s' "${words[@]}"; }; format one two`, true},
		{`format() { local IFS=,; printf '%s' "$*"; }; format red green`, true},
		{`format() { local name=blue IFS=$'\t'; printf '%s' "$name"; }; format`, true},
		{`format() { local IFS="$input"; }; format`, false},
		{`format() { local -a IFS=(a b); }; format`, false},
		{`format() { local -a labels+=(red); }; format`, false},
		{`format() { local -a labels=(red) other; }; format`, false},
		{`format() { local -a -r labels=(red); }; format`, false},
		{`format() { local -A labels=(red blue); }; format`, false},
		{`format() { local -a labels=(red) labels=(green); }; format`, false},
		{`local -a labels=(red)`, false},
		{`format() { local status=blue; }; printf ok; status=$?; format; [ $status -eq 0 ]`, true},
		{`inner() { local status=blue; }; outer() { local status=$?; inner; [ $status -eq 0 ]; }; outer`, true},
		{`format() { local items=(a); }; items=(one two); format; i=0; value=${items[i]}`, true},
		{`format() { local items=(a); }; format; i=0; value=${items[i]}`, false},
		{`format() { if [ -f file ]; then local status; fi; status=blue; }; status=$?; format; [ $status -eq 0 ]`, false},
		{`items=(one two); (( ${#items[@]} > 1 ))`, true},
		{`items=(); (( ${#items[@]} > 1 ))`, true},
		{`items=(); (( ${#items[@]} ))`, true},
		{`items=(); n=$((5 % ${#items[@]}))`, false},
		{`items=(); n=$((5 / (${#items[@]})))`, false},
		{`items=(one); n=$((5 / ${#items[@]}))`, true},
		{`items=(); n=$((${#items[@]} / 5))`, true},
		{`(( ${#items[@]} > 1 ))`, false},
		{`items=("$@"); (( ${#items[@]} > 1 ))`, true},
		{`items=("$@"); n=$((5 % ${#items[@]}))`, false},
	} {
		checkBashHookCoverage(t, tc.body, tc.complete)
	}
}

func TestBashIndexedDefaultsAndDecimalPrefix(t *testing.T) {
	for _, tc := range []struct {
		body     string
		complete bool
	}{
		{`items=(red blue); i=0; value=${items[i]:-none}`, true},
		{`items=(red blue); i=0; value="${items[$i]-none}"`, true},
		{`items=(red blue); i=$input; value=${items[i]:-none}`, false},
		{`items=(red blue); i=0; value=${items[i++]:-none}`, false},
		{`items=(red blue); i=0; value=${items[i]:-${other:=changed}}`, false},
		{`items=(red blue); i=0; value=${items[i]:=changed}`, false},
		{`items=(dir/red blue); i=0; value="${items[i]##*/}"`, true},
		{`items=(dir/red blue); i=0; [ "${items[i]##*/}" = red ]`, true},
		{`items=(dir/red blue); i=$input; [ "${items[i]##*/}" = red ]`, false},
		{`items=(dir/red blue); i=0; [ ${items[i]##*/} = red ]`, false},
		{`items=(dir/red blue); i=0; [[ ${items[i]##*/} == red ]]`, true},
		{`items=(red blue); i=2; [[ ${items[i]:-none} == none ]] && echo ok`, true},
		{`items=(red blue); i=$input; [[ ${items[i]:-none} == none ]]`, false},
		{`items=(red blue); i=0; [[ ${items[i++]:-none} == none ]]`, false},
		{`items=(red blue); i=0; [[ ${items[i]:-none} -eq 1 ]]`, false},
		{`items=(red blue); i=0; while [[ ${items[i]:-none} == red ]]; do i=$input; done`, false},
		{`items=(red blue); i=0; [[ " ${items[*]:i+1} " =~ blue ]]`, true},
		{`items=(red blue); i=$input; [[ " ${items[*]:i+1} " =~ blue ]]`, false},
		{`i=0; [[ " ${items[*]:i+1} " =~ blue ]]`, false},
		{`items=(red blue); i=0; [[ " ${items[*]:i++} " =~ blue ]]`, false},
		{`items=(red blue); i=0; [[ " ${items[*]:i+1}${other:=changed} " =~ blue ]]`, false},
		{`items=(red blue); i=0; tail=("${items[@]:i+1}"); (( ${#tail[@]} <= 1 ))`, true},
		{`items=(red blue); i=$input; tail=("${items[@]:i+1}")`, false},
		{`items=(red blue); i=0; tail=("${items[@]:i++}")`, false},
		{`items=(red blue); tail=("${items[@]:1}"); next=$((5 / ${#tail[@]}))`, false},
		{`items=(dir/red blue); i=$input; value="${items[i]##*/}"`, false},
		{`items=(dir/red blue); i=0; value="${items[i]##${other:=changed}}"`, false},
		{`x=08; y=09; if ((10#$x < 10#${y})); then echo ok; fi`, true},
		{`x=08; y=$((10#$x + 1))`, true},
		{`x=$input; y=$((10#$x + 1))`, false},
		{`x=; y=$((10#$x + 1))`, false},
		{`x=-8; y=$((10#$x + 1))`, false},
		{`x=08; y=$((10#${x:-2} + 1))`, false},
	} {
		checkBashHookCoverage(t, tc.body, tc.complete)
	}
}

func TestBashIterationBindings(t *testing.T) {
	for _, tc := range []struct {
		body     string
		complete bool
	}{
		{`items=(red blue); i=0; while [ $i -lt ${#items[@]} ]; do v="${items[$i]}"; i=$((i+1)); done`, true},
		{`items=(red blue); i=0; while read -r line; do v="${items[$i]}"; i="$line"; done`, false},
		{`items=(red blue); i=0; while read -r line; do v="${items[$i]}"; items="$line"; done`, false},
		{`items=(red blue); i=0; while [ $i -lt ${#items[@]} ]; do v="${items[$i]}"; i=$((i+1)); i="$input"; done`, false},
		{`scan() { local text="$1"; local n=${#text} i=0 flag=0; while [ $i -lt $n ]; do local ch="${text:$i:1}"; if [ "$ch" = y ] && [ $flag -eq 0 ]; then flag=1; fi; i=$((i+1)); done; }; scan "$input"`, true},
		{`i=0; while read -r line; do v="${line:$i:1}"; i="$line"; done`, false},
		{`i=0; while read -r line; do v="${line:$((i++)):1}"; done`, false},
		{`i=0; while read -r line; do v="${line:$i:$len}"; done`, false},
		{`scan() { local i=0 n=${#text}; while [ $i -lt $n ]; do local ch="${text:$((i+1)):1}" next; i=$((i+1)); done; }; scan`, true},
		{`scan() { local i=0; while read -r line; do local ch="${line:$i:1}" other="${line:$index:2}"; done; }; scan`, false},
		{`count=1; while read -r line; do [ $count -eq 1 ]; done`, true},
		{`count=1; while read -r line; do [ $count -eq 1 ]; count="$line"; done`, false},
		{`count=1; while read -r line; do [ "$count" -eq 1 ]; count="$line"; done`, true},
		{`count=1; check() { [ $count -eq 1 ]; }; while read -r line; do check; count="$line"; done`, false},
		{`ids=(0 1); items=(red blue); i=0; value=${items[ids[i]]}`, true},
		{`ids=(0 1); items=(red blue); add() { ids+=("$1"); }; while read -r line; do add "$line"; done; i=0; value=${items[ids[i]]}`, false},
		{`ids=(0 1); add() { ids+=("$1"); }; while read -r line; do add "$line"; done; i=0; value=${ids[i]}`, true},
	} {
		checkBashHookCoverage(t, tc.body, tc.complete)
	}
}

func TestBashArrayJoins(t *testing.T) {
	for _, tc := range []struct {
		body     string
		complete bool
	}{
		{`if [ -f file ]; then a=(red); else a=(red blue); fi; (( ${#a[@]} > 1 ))`, true},
		{`if [ -f file ]; then a=(); else a=(red blue); fi; (( ${#a[@]} > 1 ))`, true},
		{`if [ -f file ]; then a=(); else a=(red blue); fi; n=$((4 % ${#a[@]}))`, false},
		{`if [ -f file ]; then a=(); else a=(red blue); fi; i=0; v=${a[i]}`, true},
		{`if [ -f file ]; then a=(red); else a=blue; fi; i=0; v=${a[i]}`, false},
		{`items=(red blue); if [ -f file ]; then a=(0); else a=(0 1); fi; i=0; v=${items[a[i]]}`, true},
		{`items=(red blue); if [ -f file ]; then a=(0); else a=(blue); fi; i=0; v=${items[a[i]]}`, false},
	} {
		checkBashHookCoverage(t, tc.body, tc.complete)
	}
}

func TestBashParameterData(t *testing.T) {
	for _, tc := range []struct {
		body     string
		complete bool
	}{
		{`p=${p/#\~/$HOME}; printf '%s' "$p"`, true},
		{`p=${p/#\~/${name:=blue}}`, false},
		{`source ${p/#\~/$HOME}`, false},
		{`show() { local value="${!1:-}"; printf '%s' "$value"; }; show title`, true},
		{`show() { local value="${!2:-none}"; }; show color title`, true},
		{`show() { shift; local value="${!1:-none}"; }; show color title`, true},
		{`show() { local value="${!1:-}"; }; show "$input"`, false},
		{`show() { local value="${!1:-}"; }; show 'items[0]'`, false},
		{`show() { local value="${!1:-}"; }; show IFS`, false},
		{`show() { local value="${!1:-}"; }; show`, false},
		{`show() { local value="${!1:-${title:=blue}}"; }; show color`, false},
		{`show() { local value="${!1:-}"; }; outer() { show "$input"; }; outer title`, false},
		{`show() { local value="${!1:-}"; }; outer() { while read -r line; do show "$line"; done; }; outer title`, false},
		{`title=${line//[[:cntrl:]]/ }`, true},
		{`title="${line//[[:space:]]/_}"`, true},
		{`title=${line//[[:cntrl:]]/${name:=red}}`, false},
		{`title=${line//\'/}`, true},
	} {
		checkBashHookCoverage(t, tc.body, tc.complete)
	}
}

func TestBashDefaultAssignment(t *testing.T) {
	for _, tc := range []struct {
		body     string
		complete bool
	}{
		{`: "${title:=blue}"; export title; printf '%s' "$title"`, true},
		{`count=2; : "${count:=blue}"; [ $count -eq 2 ]`, true},
		{`count=""; : "${count:=2}"; [ $count -eq 2 ]`, true},
		{`count=""; : "${count:=blue}"; [ $count -eq 2 ]`, false},
		{`: "${count:=2}"; [ $count -eq 2 ]`, false},
		{`: "${title:=${other:=blue}}"`, false},
		{`: "${title:=$(printf blue)}"`, false},
		{`: "${items[0]:=blue}"`, false},
		{`: "${IFS:=,}"`, false},
		{`readonly title=""; : "${title:=blue}"`, false},
		{`: "${title:=blue}" "${other:=red}"`, false},
		{`printf '%s' "${title:=blue}"`, false},
	} {
		checkBashHookCoverage(t, tc.body, tc.complete)
	}
}

func TestGuardedFileTimeLoop(t *testing.T) {
	const root = `dir=$(git -C "$cwd" rev-parse --show-toplevel 2>/dev/null) || exit 0
now=$(date +%s 2>/dev/null) || exit 0
`
	const loop = `for file in "$dir"/records/*.txt; do
  [ -f "$file" ] || continue
  stamp=$(stat -c %Y "$file" 2>/dev/null || stat -f %m "$file" 2>/dev/null) || continue
  case $stamp in ''|*[!0-9]*) continue ;; esac
  age=$(((now - stamp) / 60))
  if [ "$age" -gt "$limit" ]; then printf '%s %s\n' "$file" "$age"; fi
done
`
	for _, tc := range []struct {
		name, body string
		complete   bool
	}{
		{"file times", root + loop, true},
		{"absolute path", root + strings.Replace(loop, `"$dir"`, "/tmp", 1), true},
		{"unquoted suffix", root + strings.Replace(loop, `"$dir"/records/*.txt`, `/tmp/$input`, 1), false},
		{"mixed producer output", root + strings.Replace(loop, "2>/dev/null || stat", "2>&1 || stat", 1), false},
		{"unverified path", root + strings.Replace(loop, `"$dir"`, `"$input"`, 1), false},
		{"unverified format", root + strings.Replace(loop, "%Y", "%n", 1), false},
		{"unverified fallback", root + strings.Replace(loop, "stat -f %m", "cat", 1), false},
		{"shadowed producer", "stat() { printf unknown; }\n" + root + loop, false},
		{"other operand", root + strings.Replace(loop, "now - stamp", "now - unchecked", 1), false},
		{"shadowed git", "git() { printf unknown; }\n" + root + loop, false},
		{"unstable time", root + strings.Replace(loop, "done", "now=$file; done", 1), false},
		{"after loop", root + loop + "next=$((stamp + 1))", false},
		{"other guard", root + strings.Replace(loop, "case $stamp", "case $other", 1), false},
		{"write after guard", root + strings.Replace(loop, "age=$", "stamp=$input; age=$", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) { checkBashHookCoverage(t, tc.body, tc.complete) })
	}
}

func TestBashUtilityLookupLoop(t *testing.T) {
	const search = `for candidate in helper-cli helper; do
  tool="$(unalias "$candidate" 2>/dev/null; unset -f "$candidate" 2>/dev/null; command -v "$candidate")"
  [ -x "$tool" ] && break || tool=
done
[ -n "$tool" ] || exit 0
`
	const call = `result="$(printf '%s' "$input" | "$tool" list items --format "$format" 2>/dev/null)"`
	for _, tc := range []struct {
		name, body string
		complete   bool
	}{
		{"literal tools", search + call, true},
		{"overwritten", search + "tool=$input\n" + call, false},
		{"runtime list", strings.Replace(search, "helper-cli", `"$input"`, 1) + call, false},
		{"wrong lookup", strings.Replace(search, `-v "$candidate"`, `-v "$other"`, 1) + call, false},
		{"shadowed lookup", "command() { echo unknown; }\n" + search + call, false},
		{"interpreter", strings.Replace(search, "helper-cli", "bash", 1) + call, false},
		{"builtin", strings.Replace(search, "helper-cli", "echo", 1) + call, false},
		{"wrong test", strings.Replace(search, `-x "$tool"`, `-x "$other"`, 1) + call, false},
		{"unknown fallback", strings.Replace(search, "|| tool=", "|| tool=$fallback", 1) + call, false},
		{"dynamic invocation", search + `"$tool" "$operation" 2>/dev/null`, false},
	} {
		t.Run(tc.name, func(t *testing.T) { checkBashHookCoverage(t, tc.body, tc.complete) })
	}
}

func TestGuardedReadCallback(t *testing.T) {
	const script = `check() { git -C "${base:-.}" ls-remote --exit-code --heads "$1" "$2" >/dev/null 2>&1; [ $? -eq 2 ]; }
while IFS= read -r line; do
  [[ $line =~ $pattern ]] || continue
  set -f
  items=()
  for item in $line; do items+=("$item"); done
  set +f
  if [[ -n $line ]]; then check "$line" main || echo skipped; fi
  small=$(( ${#items[@]} <= 1 ))
  for item in "${items[@]:1}"; do [[ $item == skip ]] && small=1; done
  if (( small )); then echo small; fi
done < <(printf '%s\n' "$input")
`
	for _, tc := range []struct {
		name, body string
		complete   bool
	}{
		{"conditional callback", script, true},
		{"unverified count", strings.Replace(script, "${#items[@]}", "unknown", 1), false},
		{"unstable flag", strings.Replace(script, "small=1", "small=$input", 1), false},
		{"no rows", script + "next=$((small + 1))", false},
		{"changed probe", strings.Replace(script, "--heads", "--other", 1), false},
		{"unquoted probe", strings.Replace(script, `"$1"`, "$1", 1), false},
		{"shadowed continue", "continue() { echo unknown; }\n" + script, false},
		{"changed input", strings.Replace(script, "printf '%s\\n'", `"$producer"`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) { checkBashHookCoverage(t, tc.body, tc.complete) })
	}
}

func TestBashLoopStreams(t *testing.T) {
	for _, tc := range []struct {
		body     string
		complete bool
	}{
		{`set -- base; for f in "$dir"/*.txt; do [ -r "$f" ] && set -- "$@" "$f"; done; printf '%s' "$@"`, true},
		{`set -- base; for f in "$dir"/*.txt; do [ -f "$f" ] && set -- "$@" "$f"; done; source "$2"`, false},
		{`for f in "$dir"/*.txt; do [ -r "$f" ] && set -- "$@" $f; done`, false},
		{`set() { source "$path"; }; for f in "$dir"/*.txt; do [ -r "$f" ] && set -- "$@" "$f"; done`, false},
		{`now=$(date +%s); [ "$prev" -gt 0 ] && [ $((now-prev)) -lt "$limit" ]`, true},
		{`now=123; [ "$limit" -gt $((now-1)) ]`, true},
		{`now=123; [ $((now-prev)) -lt "$limit" ]`, false},
		{`now=123; [ $((now++)) -lt "$limit" ]`, false},
		{`now=123; [ $((now-1)) -lt $limit ]`, false},
		{`now=123; [ $((now-1)) -lt "${limit:=5}" ]`, false},
		{`while read -r line; do printf '%s' "$line"; done 2>/dev/null < "$file"`, true},
		{`while read -r line; do printf '%s' "$line"; done < "$file" 2>/dev/null`, true},
		{`while read -r line; do :; done < "$file" < "$other"`, false},
		{`while read -r line; do :; done 2>"$log" < "$file"`, false},
		{`write() { printf '%s' "$1"; }; save() { { write red; write blue; } > "$file"; }; save`, true},
		{`save() { printf ok; } > "$file"; save`, false},
		{`save() { { count=2; } > "$file"; }; count=blue; save; [ $count -eq 2 ]`, false},
		{`save() { { printf ok; } > $file; }; save`, false},
		{`n=$(printf '%s' "$line" | grep -c . || true); : "${n:=0}"; (( n > 1 ))`, true},
		{`n=$(printf '%s' "$line" | grep -c "$pattern" || true); (( n > 1 ))`, false},
		{`n=$(printf '%s' "$line" | grep -c --help || true); (( n > 1 ))`, false},
		{`n=$(printf '%s' "$line" | grep -c . || echo 0); (( n > 1 ))`, false},
		{`total=0; for row in "${rows[@]}"; do n=$(printf '%s' "$row" | grep -c . || true); : "${n:=0}"; total=$((total+n)); done; (( total > 1 ))`, true},
		{`total=0; for row in "${rows[@]}"; do n="$row"; : "${n:=0}"; total=$((total+n)); done`, false},
		{`for row in "${rows[@]}"; do n=1; : "${n:=0}"; done; (( n > 1 ))`, false},
	} {
		checkBashHookCoverage(t, tc.body, tc.complete)
	}
}

func TestBashLiteralIndexLoop(t *testing.T) {
	for _, tc := range []struct {
		items    string
		complete bool
	}{
		{"0 1 2", true},
		{"0 1 2 3 4 5 6 7", true},
		{"0 1 2 3 4 5 6 7 8", false},
		{`0 "$input" 2`, false},
		{"0 other 2", false},
	} {
		checkBashHookCoverage(t, `items=(red green blue); for i in `+tc.items+`; do value=${items[i]:-none}; done`, tc.complete)
	}
}

func TestBashLiteralIndexLoopState(t *testing.T) {
	const prefix = `items=(red green blue); for i in 0 1 2; do value=${items[i]:-none}; `
	checkBashHookCoverage(t, prefix+`done; last=${items[i]:-none}`, true)
	checkBashHookCoverage(t, prefix+`i=$input; done; last=${items[i]:-none}`, false)
	checkBashHookCoverage(t, prefix+`break; done`, false)
	checkBashHookCoverage(t, `items=(red green blue); for i in 0 1 2; do i=$input; value=${items[i]:-none}; done`, false)
}

func TestBashBackgroundArrayIsolation(t *testing.T) {
	for _, tc := range []struct {
		body     string
		complete bool
	}{
		{`cmd=(printf ok); "${cmd[@]}"`, true},
		{`cmd=(printf ok); cmd=("$runtime") & "${cmd[@]}"`, true},
		{`cmd=(printf ok); cmd=("$runtime"); "${cmd[@]}"`, false},
		{`cmd=(printf ok); (cmd=("$runtime")); "${cmd[@]}"`, true},
		{`cmd=(printf ok); if test -f flag; then cmd=("$runtime"); fi; "${cmd[@]}"`, false},
	} {
		checkBashHookCoverage(t, tc.body, tc.complete)
	}
}
