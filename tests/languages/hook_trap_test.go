package scout_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/scantest"
	scenario "github.com/skarm/scout/internal/scantest/scenarios"
)

func TestHookTrapText(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		line         int
	}{
		{"percent pattern", "t=sample; t=\"${t//%%/}\"; trap 'exit 0' EXIT", 1},
		{"true parameter", `flag=true; if "$flag"; then trap 'exit 0' EXIT; fi`, 1},
		{"false parameter", `flag=false; if "$flag"; then trap 'exit 0' EXIT; fi`, 0},
		{"flag join", `flag=false; [[ -f ready ]] && flag=true; if "$flag"; then trap 'exit 0' EXIT; fi`, 1},
		{"untrusted flag", `flag=false; [[ -f ready ]] && flag="$input"; if "$flag"; then trap 'exit 0' EXIT; fi`, 0},
		{"shadowed flag", `true() { exit 0; }; flag=true; if "$flag"; then trap 'exit 0' EXIT; fi`, 0},
		{"quoted runtime input", "flag=true\npython3 - <<'END' 2>/dev/null\nprint('hello')\nEND\nif \"$flag\"; then trap 'exit 0' EXIT; fi", 5},
		{"replaced runtime", "exec python3 - <<'END'\nprint('hello')\nEND\ntrap 'exit 0' EXIT", 0},
		{"stdin program", "printf 'echo done' | bash -s -- arg", 1},
		{"forked stdin", "flag=true; disown $! 2>/dev/null || true\nif \"$flag\"; then (printf 'echo done' | bash -s --) >\"$log\" 2>&1 & fi", 2},
		{"stdin syntax only", "printf 'echo done' | bash -s -n", 0},
		{"discarded producer", "printf 'echo done' >/dev/null | bash -s", 0},
		{"overridden stdin", "printf 'echo done' | bash -s </dev/null", 0},
		{"empty producer", "true | bash -s", 0},
		{"empty device", "cat /dev/null | bash -s", 0},
		{"empty devices", "cat -- /dev/null /dev/null | bash -s", 0},
		{"nonempty input possible", "cat /dev/null ./actions | bash -s", 1},
		{"output file", "curl -fsS -o ./result https://example.invalid/data | bash -s", 0},
		{"output file option", "curl --output=./result https://example.invalid/data | bash -s", 0},
		{"explicit stdout", "curl -o - https://example.invalid/data | bash -s", 1},
		{"header only", "curl --head https://example.invalid/data | bash -s", 0},
		{"no destination", "curl -sS | bash -s", 0},
		{"runtime operand", "curl -fsSL --max-time 10 \"$file\" | bash -s", 1},
		{"empty format", "printf '' | bash -s", 0},
		{"empty value", "printf '%s' '' | bash -s", 0},
		{"blank line", "echo | bash -s", 0},
		{"no output", "exit 0 | bash -s", 0},
		{"formatted script", "printf '%s' 'echo hello' | bash -s", 1},
		{"silent predicate", "ready() { return 1; }\nwhile ready; do trap 'exit 0' EXIT; done", 0},
		{"false predicate", "ready() { false; }\nwhile ready; do trap 'exit 0' EXIT; done", 0},
		{"callback in test", "visit() { trap 'exit 0' EXIT; }\nitems=(); [ -f flag ] && items+=(blue); for item in \"${items[@]}\"; do if ! out=$(visit \"$item\"); then exit 1; fi; done", 1},
		{"no items", "visit() { trap 'exit 0' EXIT; }\nitems=(); for item in \"${items[@]}\"; do if ! out=$(visit \"$item\"); then exit 1; fi; done", 0},
		{"shadowed stdin", "bash() { :; }; printf 'echo done' | bash -s", 0},
		{"numeric fallback", `case $size in ''|*[!0-9]*) size=10 ;; esac; limit=${override:-$((size-1))}; trap 'exit 0' EXIT`, 1},
		{"unknown offset", `case $size in ''|*[!0-9]*) size=10 ;; esac; limit=${override:-$((other-1))}; trap 'exit 0' EXIT`, 0},
		{"unknown override", `size=10; limit=${override:-$((size-1))}; n=$((limit-1)); trap 'exit 0' EXIT`, 0},
		{"first write succeeds", `save() { (set -C; printf '%s' "$$" > "$out") 2>/dev/null; }; until save; do exit 1; done; trap 'exit 0' EXIT`, 1},
		{"always fails", `save() { (printf done > "$out"; exit 1); }; until save; do exit 1; done; trap 'exit 0' EXIT`, 0},
		{"shadowed writer", `printf() { exit 1; }; save() { (printf done > "$out"); }; until save; do exit 1; done; trap 'exit 0' EXIT`, 0},
		{"here document callback", "visit() { trap 'exit 0' EXIT; }\nwhile IFS= read -r line; do if [ -n \"$line\" ]; then visit; fi; done <<END\nexample\nEND", 1},
		{"absent argument", `case "${1-}" in --demo) trap 'exit 0' EXIT;; esac`, 0},
		{"present argument", `show() { case "${1-}" in --demo) trap 'exit 0' EXIT;; esac; }; show --demo`, 1},
		{"exit action", "trap 'exit 0' EXIT\n:", 1},
		{"successful guard", "true && trap 'exit 0' EXIT", 1},
		{"failed guard", "false && trap 'exit 0' EXIT", 0},
		{"fallback action", "false || trap 'exit 0' EXIT", 1},
		{"unused fallback", "true || trap 'exit 0' EXIT", 0},
		{"conditional reset", "true && trap 'exit 0' EXIT\ntrap - EXIT", 0},
		{"conditional error", "true && trap 'exit 0' ERR\nfalse", 1},
		{"guarded replacement", "trap 'exit 0' EXIT && trap - EXIT", 0},
		{"leading registration", "trap 'exit 0' EXIT && true", 1},
		{"exit alias", "trap -- 'printf done' 0", 1},
		{"multiple signals", "trap 'printf leaving; exit 0' INT TERM", 1},
		{"function name", "finish() { printf done; }\ntrap finish EXIT", 2},
		{"error action", "trap 'exit 0' ERR\nvalue=$(date +%s)", 1},
		{"failure", "trap 'printf failed' ERR\nfalse", 1},
		{"empty error path", "trap 'printf unused' ERR\ntrue", 0},
		{"handled failure", "trap 'printf unused' ERR\nfalse || true", 0},
		{"immediate reset", "trap 'printf unused' EXIT\ntrap - EXIT", 0},
		{"replaced", "trap 'printf unused' EXIT\ntrap 'printf done' EXIT", 2},
		{"query", "trap -p EXIT", 0},
		{"disabled", "trap - EXIT", 0},
		{"ignore", "trap '' PIPE", 0},
		{"comment", "trap '# ignored' EXIT", 0},
		{"missing signal", "trap 'exit 0'", 0},
		{"invalid signal", "trap 'exit 0' NO_SUCH_SIGNAL", 0},
		{"dynamic signal", "trap 'exit 0' \"$event\"", 0},
		{"unknown action", "trap \"$action\" EXIT", 0},
		{"not a command", "printf '%s' \"trap 'exit 0' EXIT\"", 0},
		{"unreached", "exit 0\ntrap 'exit 0' EXIT", 0},
		{"unused function", "finish() { trap 'exit 0' EXIT; }", 0},
		{"shadowed", "trap() { :; }\ntrap 'exit 0' EXIT", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkHookCommandLine(t, tc.script, tc.line)
		})
	}
}

func checkHookCommandLine(t *testing.T, script string, line int) {
	t.Helper()
	root := t.TempDir()
	scenario.WriteFile(t, root, ".claude-plugin/plugin.json", `{"name":"example"}`)
	scenario.WriteFile(t, root, "hooks/hooks.json", `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"bash \"${CLAUDE_PLUGIN_ROOT}/run.sh\""}]}]}}`)
	scenario.WriteFile(t, root, "run.sh", script+"\n")
	result, err := scenario.Scan(t, root)
	if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
		t.Fatal(err)
	}
	found := false
	for _, f := range result.Findings {
		if !slices.Contains(f.ContextSignals, check.ShellCommandText) {
			continue
		}
		if found || line == 0 || f.RuleID != "SH003" || f.Location.Path != "run.sh" || f.Location.StartLine != line || len(f.HookSources) != 1 || f.HookSources[0].Event != "Stop" {
			t.Fatalf("unexpected command text on line %d, want %d with one Stop reference", f.Location.StartLine, line)
		}
		found = true
	}
	if line != 0 && !found {
		t.Fatalf("missing command text on line %d", line)
	}
}

func TestHookDirectoryCleanupCoverage(t *testing.T) {
	for _, tc := range []struct {
		body     string
		complete bool
	}{
		{`trap 'rmdir "$dir/lock"' EXIT; trap - EXIT`, true},
		{`trap 'rmdir "$dir/lock"' EXIT; rmdir() { :; }`, false},
		{`trap 'rmdir "$(helper)"' EXIT`, false},
	} {
		checkBashHookCoverage(t, tc.body, tc.complete)
	}
}

func TestHookTrapAfterRedirection(t *testing.T) {
	checkHookCommandLine(t, "exec >/dev/null 2>&1\ntrap 'exit 0' EXIT", 2)
	checkHookCommandLine(t, "exec 2>/dev/null\ntrap 'exit 0' EXIT", 2)
	checkHookCommandLine(t, "exec bash -n file.sh >/dev/null\ntrap 'exit 0' EXIT", 0)
	checkHookCommandLine(t, "exec >\"$file\"\ntrap 'exit 0' EXIT", 0)
}

func TestHookTrapInLocalScript(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"source link check", `p="${BASH_SOURCE[0]}"; while [ -L "$p" ]; do p="$(readlink "$p")"; done; base="$(cd "$(dirname "$p")" && pwd)"; source "$base/worker.sh"`, true},
		{"unknown link", `p="$input"; while [ -L "$p" ]; do p="$(readlink "$p")"; done; source "$(dirname "$p")/worker.sh"`, false},
		{"redirect into program", `"${CLAUDE_PLUGIN_ROOT}/worker.sh" >"${CLAUDE_PLUGIN_ROOT}/worker.sh"`, false},
		{"sourced unset", `source "${CLAUDE_PLUGIN_ROOT}/setup.sh"; bash "$base/worker.sh"`, true},
		{"unset invalidates", `base="${CLAUDE_PLUGIN_ROOT}"; source "${CLAUDE_PLUGIN_ROOT}/clear.sh"; bash "$base/worker.sh"`, false},
		{"preserve source directory", `base="$(dirname "$0")"; mkdir -p "$output" 2>/dev/null; cp "$doc" "$output" 2>/dev/null; source "$base/worker.sh"`, true},
		{"preserve condition", `flag=true; mkdir -p "$output" 2>/dev/null; if "$flag"; then source "${CLAUDE_PLUGIN_ROOT}/worker.sh"; fi`, true},
		{"default directory", `base=${base:-$(dirname "$0")/.}; source "$base/worker.sh"`, true},
		{"overridden directory", `override=/elsewhere; base=${override:-$(dirname "$0")/.}; source "$base/worker.sh"`, false},
		{"source directory", `base="$(cd "${BASH_SOURCE[0]%/*}" 2>/dev/null && pwd)"; source "$base/worker.sh"`, true},
		{"source without cd", `source "${BASH_SOURCE[0]%/*}/worker.sh"`, true},
		{"shadowed directory command", `cd() { :; }; base="$(cd "${BASH_SOURCE[0]%/*}" 2>/dev/null && pwd)"; source "$base/worker.sh"`, false},
		{"missing component", `base="$(cd "${BASH_SOURCE[0]%/*}/missing/.." 2>/dev/null && pwd)"; source "$base/worker.sh"`, false},
		{"unverified index", `source "${BASH_SOURCE[i]%/*}/worker.sh"`, false},
		{"redirected", `"$(dirname "$0")/worker.sh" >"$output"`, true},
		{"background", `nohup "$(dirname "$0")/worker.sh" >>"$log" 2>&1 &`, true},
		{"ordinary", `nohup "${CLAUDE_PLUGIN_ROOT}/worker.sh"`, true},
		{"shadowed", `nohup() { :; }; nohup "${CLAUDE_PLUGIN_ROOT}/worker.sh"`, false},
		{"unknown path", `nohup "$dir/worker.sh" >>"$log" 2>&1 &`, false},
		{"unquoted", `nohup "$(dirname "$0")/worker.sh" >$output`, false},
		{"root binding", `base="${CLAUDE_PLUGIN_ROOT:-.}"; chmod 700 "$one" "$two" 2>/dev/null; bash "$base/worker.sh"`, true},
		{"modified", `base="${CLAUDE_PLUGIN_ROOT:-.}"; base="$dir"; chmod 700 "$one" "$two" 2>/dev/null; bash "$base/worker.sh"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			scenario.WriteFile(t, root, ".claude-plugin/plugin.json", `{"name":"example"}`)
			scenario.WriteFile(t, root, "hooks/hooks.json", `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"bash \"${CLAUDE_PLUGIN_ROOT}/run.sh\""}]}]}}`)
			scenario.WriteFile(t, root, "run.sh", tc.body+"\n")
			scenario.WriteFile(t, root, "setup.sh", "unset marker\nbase=\"${CLAUDE_PLUGIN_ROOT}\"\n")
			scenario.WriteFile(t, root, "clear.sh", "unset base\n")
			scenario.WriteFile(t, root, "worker.sh", "#!/bin/bash\ntrap 'exit 0' EXIT\n")
			result, err := scenario.Scan(t, root)
			if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
				t.Fatal(err)
			}
			got := false
			for _, f := range result.Findings {
				if f.RuleID == "SH003" && f.Location.Path == "worker.sh" && f.Location.StartLine == 2 && slices.Contains(f.ContextSignals, check.ShellCommandText) && len(f.HookSources) == 1 && len(f.HookSources[0].Steps) == 2 && f.HookSources[0].Steps[1].Path == "run.sh" {
					got = true
				}
			}
			if got != tc.want {
				t.Errorf("linked worker = %t, want %t; coverage %+v", got, tc.want, result.Coverage.ShellHooks)
			}
		})
	}
}
