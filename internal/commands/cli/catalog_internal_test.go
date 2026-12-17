//go:build coreonly && clicheck

package cli

import (
	"bytes"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/commands/compat"
)

func TestCLIContractCommandCatalog(t *testing.T) {
	c := commands(t.Context())
	if len(c) != len(routes()) {
		t.Fatal("duplicate command path")
	}
	formats := slices.Clone(c["scan"][flagFormat].choices)
	words := c.words()
	if !slices.Equal(formats, c["scan"][flagFormat].choices) {
		t.Fatal("completion generation reordered the registry")
	}
	labels := regexp.MustCompile("(?m)^  --([a-z][a-z0-9-]*)")
	for _, spec := range routes() {
		t.Run(spec.name, func(t *testing.T) {
			r := c[spec.name]
			if spec.kind == noFlags {
				return
			}
			if len(r) == 0 {
				t.Fatal("missing option registry")
			}
			args := strings.Fields(spec.name)
			if spec.kind == inspectionFlags && spec.name != "state approve" {
				args = append(args, "--help-all")
			} else {
				args = append(args, "--help")
			}
			var output bytes.Buffer
			if code := Run(t.Context(), args, &output, &output); code != 0 {
				t.Fatalf("help returned %d: %s", code, output.String())
			}
			matches := labels.FindAllStringSubmatch(output.String(), -1)
			if len(matches) != len(r) {
				t.Fatalf("help lists %d options, registry has %d", len(matches), len(r))
			}
			seen := map[string]bool{}
			for _, match := range matches {
				name := match[1]
				o, ok := r[name]
				if !ok || seen[name] {
					t.Fatal("unexpected or repeated option", name)
				}
				seen[name] = true
				if !slices.Contains(words[spec.name], "--"+name) {
					t.Fatal("missing completion", name)
				}
				if o.short != "" {
					short, found := r.short(o.short)
					if !found || short.name != name || !slices.Contains(words[spec.name], o.short) {
						t.Fatal("conflicting short option", name, o.short)
					}
				}
				if len(o.choices) > 0 && o.initial != "" && !slices.Contains(o.choices, o.initial) {
					t.Fatal("invalid default", name, o.initial)
				}
			}
			if code := Run(t.Context(), append(strings.Fields(spec.name), "--not-a-scout-option"), io.Discard, io.Discard); code != 2 {
				t.Fatal("invalid option accepted")
			}
		})
	}
}

func TestCLIContractCommandOptionScope(t *testing.T) {
	c := commands(t.Context())
	for name, invalid := range map[string][]string{
		"state approve":   {"report", "format", "history-dir"},
		"pack audit":      {"pack", "rotate-from-key-sha256", "previous-sha256"},
		"pack update":     {"pack"},
		"pack rollback":   {"pack"},
		"baseline create": {"fingerprint"},
		"scan --repo":     {"changes", "repo", "allow-download"},
		"compare --repo":  {"save-candidate", "repo"},
	} {
		for _, key := range invalid {
			if _, ok := c[name][key]; ok {
				t.Errorf("%s exposes --%s", name, key)
			}
		}
	}
}

func TestCLIContractCompatibilityCatalog(t *testing.T) {
	for name, r := range commands(t.Context()) {
		rules := r.rules(name)
		var help bytes.Buffer
		r.help(name, "help-all", &help)
		for _, rule := range rules {
			if !strings.Contains(help.String(), rule.Text("--")) {
				t.Errorf("%s missing help for %v", name, rule)
			}
			for _, term := range slices.Concat(rule.When, rule.Options) {
				key, value, _ := compat.Split(term)
				o, ok := r[key]
				if !ok {
					t.Errorf("%s: unknown rule option %s", name, key)
				}
				if value != "" && !o.boolean && !(key == flagChecks && len(compat.RequiredChecks(value)) > 0) && !(o.repeat && value == compat.Multiple) && !slices.Contains(o.choices, value) {
					t.Errorf("%s: invalid value %s", name, term)
				}
			}
		}
	}
}

func TestCLIContractCompatibilityValidation(t *testing.T) {
	for _, test := range []struct{ args, diagnostic string }{
		{"scan --review --allow-source-upload", "requires --llm-endpoint"},
		{"scan --review --allow-source-upload --llm-endpoint x --llm-model demo --llm-provider bedrock", "requires --llm-aws-region"},
		{"scan -G --allow-download --download-sha256 test", "conflicts with --download-sha256"},
		{"discover --snapshot f", "requires --agent"},
		{"discover --snapshot f --agent codex --project a --project b", "multiple --project"},
		{"scan -R --policy team --pack f", "conflicts with --pack"},
		{"scan -R --pack-version 0", "positive integer"},
		{"scan -R --state=", "nonempty value"},
		{"scan -p custom --checks none --rulepack x", "--checks without yara"},
		{"scan --show-config --format markdown", "conflicts with"},
		{"scan -i a -E", "--stdin conflicts with --environment"},
		{"scan --allow-download=false --follow-external", "requires --allow-download"},
		{"scan --external-depth 2", "requires --follow-external"},
		{"scan --git-auth-user user --allow-download", "requires --git-auth-origin"},
		{"scan --osv-snapshot-dir a --allow-osv-network", "conflicts with --allow-osv-network"},
		{"scan --rulepack a -y b", "--rulepack conflicts with --yara"},
		{"scan --review=false --llm-model demo", "requires --review"},
		{"compare -R --pr-path a", "requires --pr-head"},
		{"scan -R --state a --save-candidate b", "conflicts with --save-candidate"},
		{"scan -R --state-key k", "requires --state"},
		{"snapshot compare -s snap --empty --root a=b", "conflicts with --root"},
		{"config show --defaults --review=false", "--defaults accepts only --format"},
		{"mcp --transport stdio --origin example", "requires --transport=http"},
		{"baseline approve --from a --expires b --format yaml -o c", "requires --dry-run"},
		{"discover --scan -o a", "conflicts with --output"},
		{"pack import --pack a --pack-store b", "conflicts with --pack-store"},
	} {
		var diag bytes.Buffer
		if code := Run(t.Context(), strings.Fields(test.args), io.Discard, &diag); code != 2 || !strings.Contains(diag.String(), test.diagnostic) {
			t.Errorf("%s: code=%d, first line %s", test.args, code, strings.Split(diag.String(), "\n")[0])
		}
	}
}

func TestCLIContractCompatibilityCompletions(t *testing.T) {
	c := commands(t.Context())
	for _, tc := range []struct{ cmd, seen, blocked string }{
		{"config show", "@defaults", "--workers"},
		{"scan --repo", "@save-candidate", "--state-key"},
		{"scan", "allow-download=false", "--external-depth"},
		{"scan", "allow-source-upload=false", "--llm-model"},
		{"scan", "@llm-api-key-env", "--llm-aws-region"},
		{"discover", "project=multiple", "--snapshot"},
		{"scan", "@stdin", "-E"},
		{"scan", "environment=true", "-i"},
		{"scan", "review=false", "-p=review"},
		{"scan", "checks=subset", "--profile=standard"},
		{"scan --repo", "@state", "--save-candidate"},
		{"snapshot compare", "empty=true", "--candidate"},
		{"mcp", "@token-env", "--transport=stdio"},
	} {
		if !slices.Contains(c[tc.cmd].exclusions(tc.cmd)[tc.seen], tc.blocked) {
			t.Error(tc)
		}
	}
}
