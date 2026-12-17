//go:build coreonly && clicheck

package cli_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Exercise the generated scripts with the shell's own argument splitting.
func TestCLIIntegrationCompletions(t *testing.T) {
	for _, shell := range []struct{ name, flag, body string }{
		{"bash", "--noprofile", `source "$1"; shift; COMP_WORDS=(scout "$@" ""); COMP_CWORD=$(("${#COMP_WORDS[@]}"-1)); _scout; printf '%s\n' "${COMPREPLY[@]}"`},
		{"zsh", "-f", `compdef(){ :; }; compadd(){ echo "$@"; }; _files(){ :; }; source "$1"; shift; words=(scout "$@" ""); CURRENT=$#words; _scout`},
		{"fish", "-N", `source $argv[2]; set -e argv[1..2]; complete -C "scout $argv "`},
	} {
		t.Run(shell.name, func(t *testing.T) {
			path, err := exec.LookPath(shell.name)
			if err != nil {
				t.Fatal(err)
			}
			script := filepath.Join("..", "..", "..", "completions", "scout."+shell.name)
			for _, tc := range []struct{ args, include, exclude string }{
				{"scan -RA", "--state", "--files -A"},
				{"scan -R -A", "--state", "--files -A"},
				{"scan project -R", "", "--state --repo --format"},
				{"compare old", "", "--repo --format"},
				{"scan -", "", "--repo --stdin"},
				{"scan -EG", "--report", "--stdin --download-sha256"},
				{"scan -f json", "-r --report", "--format"},
				{"scan -r one", "--report", "--files"},
				{"scan -o -R", "--stdin", "--files"},
				{"scan -i sample", "--report", "-E"},
				{"scan --review=false -p", "standard", "review"},
				{"scan --allow-download=false", "--config --environment --format", "--external-depth -G --git"},
				{"scan --checks none -p", "custom", "standard"},
				{"scan --checks none", "--config", "--rulepack"},
				{"scan --rulepack file --checks", "yara", "none"},
				{"scan --profile standard --checks", "python,yaml,toml,yara,patterns", "python none"},
				{"scan -R --save-candidate file", "--project-id", "--state-key"},
				{"scan --llm-api-key-env KEY", "--review", "--llm-aws-region"},
				{"config show --defaults", "-f --format", "--workers --defaults"},
				{"mcp --token-env KEY --transport", "http", "stdio"},
				{"discover -s file --project root", "--agent", "--project"},
				{"discover --project a --project b", "--scan --agent", "--snapshot"},
				{"scan --checks python,yaml", "--config", "-y"},
				{"scan --checks python,yara", "--rulepack", "--state"},
				{"scan --rulepack a --checks", "yara", "none"},
				{"scan --profile review", "--review", "--repo -R"},
				{"scan --profile custom --checks", "none", "selected"},
				{"scan --checks none --profile", "custom", "standard"},
				{"scan -R --checks none --profile", "custom", "review"},
				{"scan --allow-source-upload=false --profile", "custom", "review"},
				{"scan -R --files activation", "--state", "-A"},
				{"scan --format json", "--report", "-f"},
				{"scan --report x", "--report", "--files"},
				{"scan --stdin foo", "--report", "--repo"},
				{"compare -r x", "-r", "--files"},
				{"scan --config x", "-R", "-c"},
				{"scan -R --state-key k", "--state", "--state-key"},
				{"scan --review=false", "--output", "--review"},
				{"discover --snapshot f --agent", "codex", "all"},
				{"discover -s f --project a", "--agent", "--project"},
				{"discover --agent all", "--scan", "--snapshot"},
				{"scan --save-candidate a -R", "--project-id", "--state-key"},
				{"scan -R --state-key a", "--state", "--save-candidate"},
				{"scan --allow-source-upload=false -p", "standard", "review"},
				{"scan -G", "--revision", "--download-sha256"},
				{"scan --download-sha256 a", "--revision", "-G"},
				{"scan --llm-aws-region a", "--review", "--llm-api-key-env"},
				{"scan --llm-api-key-env a", "--review", "--llm-aws-region"},
				{"scan --checks patterns,toml,yaml,yara,python -p", "standard", "selected"},
				{"scan -i foo", "--format", "--environment"},
				{"scan -o -i", "--environment", "--files"},
				{"scan --show-config -f", "json", "markdown"},
				{"scan --llm-provider bedrock", "--llm-aws-region", "--llm-api-key-env"},
				{"scan -R --state foo", "--state-envelope", "--save-candidate"},
				{"scan -R --policy team", "--config", "--pack-key"},
				{"mcp --token-env EXAMPLE --transport", "http", "stdio"},
				{"mcp --transport stdio", "--target", "--token-env"},
				{"snapshot compare --candidate x", "--snapshot", "--root"},
				{"snapshot compare --empty=false", "--root", "--environment"},
				{"discover --no-project", "--agent", "--project"},
				{"scan -R --files", "activation", "selected"},
				{"scan --rulepack x", "--rulepack-sha256", "-y"},
				{"scan --osv-snapshot-dir x", "--osv-cache", "--allow-osv-network"},
				{"compare -R --changes", "all", "selected"},
			} {
				args := append([]string{shell.flag, "-c", shell.body, "test", script}, strings.Fields(tc.args)...)
				out, err := exec.CommandContext(t.Context(), path, args...).CombinedOutput()
				if err != nil {
					t.Errorf("%s: %v %.140s", tc.args, err, out)
					continue
				}
				words := strings.Fields(string(out))
				for _, word := range strings.Fields(tc.include) {
					if !slices.Contains(words, word) {
						t.Errorf("%s: missing %s in %.140s", tc.args, word, out)
					}
				}
				for _, word := range strings.Fields(tc.exclude) {
					if slices.Contains(words, word) {
						t.Errorf("%s: unexpected %s in %.140s", tc.args, word, out)
					}
				}
			}
		})
	}
}

func TestCLIIntegrationGenerated(t *testing.T) {
	dir := os.Getenv("SCOUT_CLI_BIN_DIR")
	if dir == "" {
		t.Fatal("run make check-cli-full")
	}
	checkGeneratedFiles(t, func(t *testing.T, file, command string, expected []byte) {
		for _, name := range []string{"scout", "scout-core"} {
			data, err := exec.CommandContext(t.Context(), filepath.Join(dir, name), strings.Fields(command)...).Output()
			if err != nil || !bytes.Equal(expected, data) {
				t.Errorf("%s %s differs from %s (execution error: %v)", name, command, file, err)
			}
		}
	})
}
