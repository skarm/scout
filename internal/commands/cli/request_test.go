//nolint:testpackage // Exercises private implementation details and package fixtures.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/skarm/scout"
	configfile "github.com/skarm/scout/internal/commands/config"
	"github.com/skarm/scout/internal/signatures"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/osv"
)

func TestGitCredentialsRequireExplicitGrantAndEnvironment(t *testing.T) {
	const tokenEnv = "SCOUT_TEST_GIT_TOKEN"
	t.Setenv(tokenEnv, "")
	flags := []string{"--git-auth-origin", "https://git.example.org", "--git-auth-user", "user", "--git-token-env", tokenEnv}
	if _, err := parseRequest("scan", flags, io.Discard); err == nil || !strings.Contains(err.Error(), "--allow-download") {
		t.Fatalf("credentials accessed before network consent: %v", err)
	}
	args := append([]string{"--allow-download", "--git"}, flags...)
	if _, err := parseRequest("scan", args, io.Discard); err == nil || !strings.Contains(err.Error(), "unset or empty") {
		t.Fatalf("empty token accepted: %v", err)
	}
	t.Setenv(tokenEnv, "fixture-git-token")
	r, err := parseRequest("scan", args, io.Discard)
	if err != nil || r.settings.Scanner.Download == nil || !r.settings.Scanner.Download.Git || r.settings.Scanner.Download.GitAuth == nil {
		t.Fatalf("explicit Git settings were not configured: %v", err)
	}
}

func TestConfigValidationReturnsThePreparedInspectionWithoutTargets(t *testing.T) {
	args := append([]string{"config", "validate"}, reducedCommandFlags()...)
	var stdout, stderr bytes.Buffer
	if code := Run(context.Background(), args, &stdout, &stderr); code != 0 {
		t.Fatalf("code=%d stderr=%s", code, &stderr)
	}
	var plan struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &plan); err != nil || plan.Name != "custom" {
		t.Fatalf("invalid prepared inspection: %s %v", &stdout, err)
	}
	for _, extra := range [][]string{
		{"unexpected"},
		{"--fail-on", "unknown"},
		{"--baseline", filepath.Join(t.TempDir(), "missing")},
		{"--output", filepath.Join(t.TempDir(), "plan.json")},
		{"--report", "json=" + filepath.Join(t.TempDir(), "plan.json")},
		{"--stdin", "ordinary.txt"},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := Run(context.Background(), append(append([]string{}, args...), extra...), &stdout, &stderr); code != 2 || stdout.Len() != 0 {
			t.Fatalf("invalid config request produced success: %d %s", code, &stdout)
		}
	}
}

func TestMCPArgumentsPreserveTransportIdentityAndTargetGrants(t *testing.T) {
	token := strings.Repeat("t", 32)
	t.Setenv("SCOUT_CLI_TEST_TOKEN", token)
	base := reducedCommandFlags()
	args := append(append([]string{}, base...), "--target", "candidate="+t.TempDir())
	invocation, err := parseMCPInvocation(context.Background(), args, io.Discard)
	if err != nil || invocation.transport != "stdio" || len(invocation.options.Targets) != 1 {
		t.Fatalf("stdio grants lost: %+v %v", invocation, err)
	}
	httpArgs := append(append([]string{}, base...), "--transport", "http", "--listen", "127.0.0.1:0", "--token-env", "SCOUT_CLI_TEST_TOKEN", "--origin", "https://review.example")
	invocation, err = parseMCPInvocation(context.Background(), httpArgs, io.Discard)
	if err != nil || invocation.options.HTTPToken != token || len(invocation.options.AllowedOrigins) != 1 {
		t.Fatalf("HTTP invocation lost explicit configuration: %+v %v", invocation, err)
	}
	t.Setenv("SCOUT_MISSING_TOKEN", "")
	for _, tc := range []struct {
		controls []string
		want     string
	}{
		{[]string{"--transport", "http", "--listen", "0.0.0.0:8000", "--token-env", "SCOUT_CLI_TEST_TOKEN"}, "numeric loopback only"},
		{[]string{"--transport", "http"}, "requires --token-env"},
		{[]string{"--transport", "http", "--token-env", "SCOUT_MISSING_TOKEN"}, "token is empty or unavailable"},
		{[]string{"--transport", "unknown"}, "--transport requires stdio or http"},
		{[]string{"--origin", "https://review.example"}, "requires --transport=http"},
	} {
		_, err := parseMCPInvocation(t.Context(), append(reducedCommandFlags(), tc.controls...), io.Discard)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("controls %v: got %v, want error containing %q", tc.controls, err, tc.want)
		}
	}
	if code := serveMCP(context.Background(), base, io.NopCloser(strings.NewReader("")), io.Discard, io.Discard); code != 0 {
		t.Fatalf("clean stdio EOF was not successful: %d", code)
	}
}

func TestRemoteTargetPinsOverlayOnlyTheExplicitInvocationValues(t *testing.T) {
	address := "https://example.invalid/candidate.zip"
	configured := scout.RemotePin{Revision: strings.Repeat("a", 40), SHA256: strings.Repeat("b", 64)}
	r := request{
		settings: configfile.DefaultSettings(),
		targets:  []string{address, "local"},
		revision: strings.Repeat("c", 40),
		sha256:   strings.Repeat("d", 64),
	}
	r.settings.RemotePins = map[string]scout.RemotePin{address: configured}
	targets, err := r.scanTargets(nil)
	expected, _ := scout.Remote(address, scout.RemotePin{Revision: r.revision, SHA256: r.sha256})
	if err != nil || len(targets) != 2 || !reflect.DeepEqual(targets[0], expected) || !targets[1].IsLocal() {
		t.Fatalf("target overlay changed: %v %v", targets, err)
	}
	if r.settings.RemotePins[address] != configured {
		t.Fatal("invocation modified the configured pin")
	}
}

func TestTrustedServiceFilesAreLoadedOnlyIntoTheirConfiguredServices(t *testing.T) {
	dir := t.TempDir()
	rules, cache := filepath.Join(dir, "extra.yar"), filepath.Join(dir, "cache.json")
	if err := os.WriteFile(rules, []byte("trusted rules"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cache, []byte("trusted cache"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := request{settings: configfile.DefaultSettings()}
	r.settings.ExtraRulesPath, r.settings.OSVCachePath = rules, cache
	options := osv.DefaultOptions()
	r.settings.Scanner.Vulnerabilities = &options
	if err := r.loadTrustedServices(nil); err != nil {
		t.Fatal(err)
	}
	if string(r.settings.Scanner.Signatures.ExtraRules) != "trusted rules" || string(r.settings.Scanner.Vulnerabilities.Offline) != "trusted cache" {
		t.Fatal("trusted services did not receive their own bytes")
	}
	r.settings.Scanner.Vulnerabilities = nil
	if err := r.loadTrustedServices(nil); err == nil {
		t.Fatal("cache was accepted without a vulnerability service")
	}
}

func TestStdinTargetsRequireOneExplicitNameAndNoPositionalInputs(t *testing.T) {
	r := request{stdinName: "candidate.md"}
	input := strings.NewReader("inert source")
	targets, err := r.scanTargets(input)
	if err != nil || len(targets) != 1 || targets[0].Label() != "candidate.md" || targets[0].IsLocal() {
		t.Fatalf("stdin identity changed: %v %v", targets, err)
	}
	for _, invalid := range []request{
		{stdinName: "candidate.md", targets: []string{"other"}},
		{},
	} {
		if _, err := invalid.scanTargets(input); err == nil {
			t.Fatal("ambiguous stdin or empty target request accepted")
		}
	}
}

func TestTrustedConfigurationCannotComeFromAnySelectedInput(t *testing.T) {
	input := t.TempDir()
	inside := filepath.Join(input, "config.json")
	if err := os.WriteFile(inside, []byte("operator bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{inside, input} {
		if _, err := readTrusted(inside, []string{target}, 100); err == nil {
			t.Fatal("target supplied trusted configuration")
		}
	}
	outside := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(outside, []byte("operator bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := readTrusted(outside, []string{input}, 100)
	if err != nil || string(data) != "operator bytes" {
		t.Fatal("separate operator configuration was rejected")
	}
}

func TestTrustedConfigurationRejectsFilesystemAliases(t *testing.T) {
	for _, names := range [][2]string{{"input", "INPUT"}, {"caf\u00e9", "cafe\u0301"}} {
		t.Run(names[0], func(t *testing.T) {
			root := t.TempDir()
			input, alias := filepath.Join(root, names[0]), filepath.Join(root, names[1])
			if err := os.Mkdir(input, 0o700); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(input)
			if err != nil {
				t.Fatal(err)
			}
			other, err := os.Stat(alias)
			if os.IsNotExist(err) {
				t.Skip("filesystem distinguishes these directory names")
			}
			if err != nil || !os.SameFile(info, other) {
				t.Fatalf("cannot establish input alias: %v", err)
			}
			config := filepath.Join(input, "config.json")
			if err := os.WriteFile(config, []byte("target-owned configuration"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := readTrusted(config, []string{alias}, 100); err == nil {
				t.Fatal("input directory alias supplied trusted configuration")
			}
		})
	}
	input, config := filepath.Join(t.TempDir(), "input.json"), filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(input, []byte("target-owned configuration"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(input, config); err != nil {
		t.Fatal(err)
	}
	if _, err := readTrusted(config, []string{input}, 100); err == nil {
		t.Fatal("input hardlink supplied trusted configuration")
	}
}

func TestMCPBoundaryFailuresDoNotProduceSuccessfulProtocolOutput(t *testing.T) {
	for _, flags := range [][]string{
		{"--unknown"},
		{"--fail-on", "unknown"},
		{"--workers", "0"},
		{"--concurrency", "0"},
		{"--target", "candidate=", "--target", "candidate=" + t.TempDir()},
	} {
		var stdout, stderr bytes.Buffer
		args := append(reducedCommandFlags(), flags...)
		code := serveMCP(context.Background(), args, io.NopCloser(strings.NewReader("")), &stdout, &stderr)
		if code != 2 || stdout.Len() != 0 {
			t.Fatalf("invalid MCP request succeeded: flags=%v code=%d stdout=%s", flags, code, &stdout)
		}
	}
	if code := serveMCP(context.Background(), reducedCommandFlags(), brokenMCPInput{}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("stdio read failure reported success: %d", code)
	}
}

func TestArgvParsingIsPassiveAndRetainsExplicitFalse(t *testing.T) {
	patch, err := parseArgv("scan", []string{"--config", "/missing/operator.json", "--review=false", "--checks", "none", "--workers", "3", "--report", "json=first.json", "--report", "sarif=second.sarif", "--", "input"}, io.Discard, nil)
	if err != nil {
		t.Fatalf("argv parsing tried to resolve operator inputs: %v", err)
	}
	if !patch.present["review"] || !patch.present["checks"] || patch.review || patch.checks.value != (scout.Checks{}) || patch.values.settings.Scanner.Concurrency.Workers != 3 || len(patch.values.reports) != 2 {
		t.Fatal("typed argv patch lost explicit false, numeric value, or repeated output")
	}
}

func TestFinalResolveDisablesConfiguredReviewBeforeCredentialAccess(t *testing.T) {
	patch, err := parseArgv("scan", []string{"--review=false", "--profile", "custom", "--checks", "none", "--", "input"}, io.Discard, nil)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := configfile.Parse([]byte(`{"review":{"provider":"chat-completions","endpoint":"https://review.invalid/v1/chat/completions","model":"configured","key_env":"EXPLICIT_REVIEW_KEY"},"scan":{"profile":"review"}}`), configfile.Grants{})
	if err != nil {
		t.Fatal(err)
	}
	lookups := 0
	r, err := patch.resolve(settings, func(string) (string, bool) { lookups++; return "", false })
	if err != nil || lookups != 0 || r.settings.Scanner.Review != nil || r.settings.Reviewer != nil || r.settings.Scanner.Profile != scout.Custom {
		t.Fatalf("disabled review resolved credentials or retained service: %d %v", lookups, err)
	}
}

func TestFinalResolveChangesOnlyExplicitServiceFields(t *testing.T) {
	patch, err := parseArgv("scan", []string{"--allow-source-upload", "--allow-download", "--llm-max-requests", "2", "--download-timeout", "11s", "--", "input"}, io.Discard, nil)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := configfile.Parse([]byte(`{"download":{"timeout":"17s","allow_loopback":true},"review":{"provider":"chat-completions","endpoint":"https://review.invalid/v1/chat/completions","model":"configured","key_env":"EXPLICIT_REVIEW_KEY","max_input_bytes":65536},"scan":{"profile":"custom","checks":{"patterns":false,"python":false,"yaml":false,"toml":false,"yara":false}}}`), patch.values.grants)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	r, err := patch.resolve(settings, func(name string) (string, bool) { names = append(names, name); return "operator-secret", true })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, ",") != "EXPLICIT_REVIEW_KEY" || r.settings.Reviewer.Provider.Model != "configured" || r.settings.Reviewer.Settings.MaxRequests != 2 || r.settings.Reviewer.Settings.MaxInputBytes != 65536 || !r.settings.Scanner.Download.AllowLoopback || r.settings.Scanner.Download.Timeout.String() != "11s" {
		t.Fatalf("final service resolution lost configured siblings or credential identity: %+v %v", r.settings.Reviewer, names)
	}
}

func TestFinalResolveRequiresDownloadGrantForEveryControl(t *testing.T) {
	for _, control := range []struct {
		name string
		args []string
	}{
		{name: "revision", args: []string{"--revision", strings.Repeat("a", 40)}},
		{name: "hash", args: []string{"--download-sha256", strings.Repeat("a", 64)}},
		{name: "loopback", args: []string{"--download-allow-loopback"}},
		{name: "timeout", args: []string{"--download-timeout", "4s"}},
	} {
		for _, grant := range []string{"", "false", "true"} {
			t.Run(control.name+"/grant="+grant, func(t *testing.T) {
				args := append([]string(nil), control.args...)
				if grant != "" {
					args = append(args, "--allow-download="+grant)
				}
				patch, err := parseArgv("scan", append(args, "--", "input"), io.Discard, nil)
				if err != nil {
					t.Fatal(err)
				}
				lookups := 0
				r, err := patch.resolve(configfile.DefaultSettings(), func(string) (string, bool) { lookups++; return "", false })
				if lookups != 0 {
					t.Fatal("download controls resolved unrelated credentials")
				}
				if grant != "true" {
					if err == nil || !strings.Contains(err.Error(), "requires --allow-download") {
						t.Fatalf("control without download consent was admitted: %v", err)
					}
					return
				}
				if err != nil || r.settings.Scanner.Download == nil || !r.settings.Scanner.Download.Enabled || r.settings.Scanner.Review != nil || r.settings.Scanner.Vulnerabilities != nil {
					t.Fatalf("explicit download grant failed or enabled unrelated services: %v", err)
				}
			})
		}
	}
	for _, args := range [][]string{
		{"--download-allow-loopback=false"},
		{"--allow-download=false", "--download-allow-loopback=false"},
	} {
		patch, err := parseArgv("scan", append(args, "--", "input"), io.Discard, nil)
		if err != nil {
			t.Fatal(err)
		}
		r, err := patch.resolve(configfile.DefaultSettings(), func(string) (string, bool) { t.Fatal("unexpected credential lookup"); return "", false })
		if err != nil || r.settings.Scanner.Download != nil {
			t.Fatalf("explicit false loopback control granted download or failed: %v", err)
		}
	}
}

// StandardProfileAvailable reports whether this build can run all standard checks.
func StandardProfileAvailable() bool {
	for _, name := range []string{"python", "yaml", "toml"} {
		if !frontend.BackendFor(name).Available {
			return false
		}
	}
	return signatures.Backend().Available
}

func TestNamedProfilesReplaceConfiguredCustomChecks(t *testing.T) {
	config := filepath.Join(t.TempDir(), "operator.json")
	if err := os.WriteFile(config, []byte(`{"scan":{"profile":"custom","checks":{"patterns":false,"python":false,"yaml":false,"toml":false,"yara":false}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"standard", "review"} {
		t.Run(profile, func(t *testing.T) {
			args := []string{"--config", config, "--profile", profile}
			if profile == "review" {
				args = append(args, "--review", "--allow-source-upload", "--llm-provider", "chat-completions", "--llm-endpoint", "https://example.invalid/review", "--llm-model", "fixture")
			}
			r, err := parseRequest("scan", append(args, "--", "inert.txt"), io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			if string(r.settings.Scanner.Profile) != profile || r.settings.Scanner.Checks != nil {
				t.Fatalf("requested %s, got %s with checks %+v", profile, r.settings.Scanner.Profile, r.settings.Scanner.Checks)
			}
			if got := r.settings.OptionSources(r.settingsFlags)["checks"]; got != "derived" {
				t.Fatalf("checks source %q", got)
			}
			if StandardProfileAvailable() {
				scanner, err := scout.New(context.Background(), r.settings.Scanner)
				if err != nil {
					t.Fatal(err)
				}
				_ = scanner.Close()
			}
		})
	}
	for _, selection := range []string{"none", "python", "patterns,yaml,toml,yara"} {
		if _, err := parseRequest("scan", []string{"--config", config, "--profile", "standard", "--checks", selection, "--", "inert.txt"}, io.Discard); err == nil || !strings.Contains(err.Error(), "--profile=custom") {
			t.Fatalf("named profile accepted partial check selection %s: %v", selection, err)
		}
	}
	for _, selection := range []string{"python,yaml,toml,yara,patterns", "patterns,yara,toml,yaml,python"} {
		r, err := parseRequest("scan", []string{"--config", config, "--profile", "standard", "--checks", selection, "--", "inert.txt"}, io.Discard)
		if err != nil || r.settings.Scanner.Profile != scout.Standard || r.settings.Scanner.Checks != nil {
			t.Fatalf("full check selection %s inherited disabled config siblings: %+v %v", selection, r.settings.Scanner, err)
		}
	}
	r, err := parseRequest("scan", []string{"--config", config, "--profile", "custom", "--checks", "python", "--", "inert.txt"}, io.Discard)
	if err != nil || r.settings.Scanner.Profile != scout.Custom || r.settings.Scanner.Checks == nil || *r.settings.Scanner.Checks != (scout.Checks{Python: true}) {
		t.Fatalf("custom profile lost its explicit check patch: %+v %v", r.settings.Scanner.Checks, err)
	}
}

func TestCustomProfilePreservesExplicitChecks(t *testing.T) {
	r, err := parseRequest("scan", []string{"--profile", "custom", "--checks", "patterns", "target"}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if r.settings.Scanner.Checks == nil || !r.settings.Scanner.Checks.Patterns || r.settings.Scanner.Checks.Python {
		t.Fatal("explicit adapted patterns discarded")
	}
}

func TestChecksSelectionReplacesConfiguredChecks(t *testing.T) {
	settings, err := configfile.Parse([]byte(`{"scan":{"profile":"custom","checks":{"python":false}}}`), configfile.Grants{})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		selection string
		want      scout.Checks
	}{
		{"", scout.Checks{YAML: true, TOML: true, YARA: true, Patterns: true}},
		{"none", scout.Checks{}},
		{"python", scout.Checks{Python: true}},
		{"yaml", scout.Checks{YAML: true}},
		{"toml", scout.Checks{TOML: true}},
		{"yara", scout.Checks{YARA: true}},
		{"patterns", scout.Checks{Patterns: true}},
		{"toml, python", scout.Checks{Python: true, TOML: true}},
		{"python,yaml,toml,yara,patterns", allStaticChecks()},
	} {
		args := []string{}
		if tc.selection != "" {
			args = append(args, "--checks", tc.selection)
		}

		patch, err := parseArgv("scan", args, io.Discard, nil)
		if err != nil {
			t.Fatal(err)
		}

		r, err := patch.resolve(settings, nil)
		if err != nil || r.settings.Scanner.Checks == nil || *r.settings.Scanner.Checks != tc.want {
			t.Fatalf("selection %q: checks=%+v error=%v", tc.selection, r.settings.Scanner.Checks, err)
		}
	}
}

func TestChecksRejectsAmbiguousListsBeforeReadingConfiguration(t *testing.T) {
	for _, args := range [][]string{
		{"--checks", ""},
		{"--checks", "unknown"},
		{"--checks", "python,python"},
		{"--checks", "python,"},
		{"--checks", "none,python"},
		{"--checks", "none", "--checks", "yaml"},
	} {
		args = append(args, "--config", "/missing/operator.json")
		if _, err := parseArgv("scan", args, io.Discard, nil); err == nil {
			t.Errorf("ambiguous selection accepted: %v", args)
		}
	}
}

func TestVulnFlagSelectsService(t *testing.T) {
	r, err := parseRequest("scan", []string{"--osv", "--allow-osv-network"}, io.Discard)
	if err != nil || r.settings.Scanner.Vulnerabilities == nil || !r.settings.Scanner.Vulnerabilities.Enabled || !r.settings.Scanner.Vulnerabilities.AllowNetwork {
		t.Fatalf("vulnerability service not enabled: %+v %v", r.settings.Scanner.Vulnerabilities, err)
	}

	r, err = parseRequest("scan", []string{"--osv=false"}, io.Discard)
	if err != nil || r.settings.Scanner.Vulnerabilities != nil {
		t.Fatalf("explicit false enabled vulnerability service: %+v %v", r.settings.Scanner.Vulnerabilities, err)
	}
}

func TestConfiguredReviewerLimitsKeepProvider(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scout.json")
	if err := os.WriteFile(path, []byte(`{"review":{"provider":"chat-completions","endpoint":"https://example.invalid/v1/chat/completions","model":"test"},"scan":{"profile":"custom","checks":{"python":false,"yaml":false,"toml":false,"yara":false}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := parseRequest("scan", []string{"--config", path, "--allow-source-upload", "--review", "--llm-max-requests", "1", "target"}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if r.settings.Scanner.Review == nil || r.settings.Scanner.Review.Settings.MaxRequests != 1 || r.settings.Scanner.Review.Provider.Identity().Model != "test" {
		t.Fatal("configured reviewer lost")
	}
}

func TestBedrockCLIUsesExplicitCredentials(t *testing.T) {
	t.Setenv("SCOUT_TEST_ACCESS", "TESTACCESS123")
	t.Setenv("SCOUT_TEST_SECRET", "fixture-secret-only")
	t.Setenv("SCOUT_TEST_SESSION", "fixture-session-only")
	common := []string{"--profile", "custom", "--checks", "none", "--review", "--allow-source-upload", "--llm-provider", "bedrock", "--llm-endpoint", "https://bedrock-runtime.us-east-1.amazonaws.com/model/test-model/invoke", "--llm-model", "test-model", "--llm-aws-region", "us-east-1", "--llm-aws-access-key-env", "SCOUT_TEST_ACCESS", "--llm-aws-secret-key-env", "SCOUT_TEST_SECRET"}
	for _, session := range []bool{false, true} {
		args := append([]string(nil), common...)
		if session {
			args = append(args, "--llm-aws-session-token-env", "SCOUT_TEST_SESSION")
		}
		args = append(args, "target")
		r, err := parseRequest("scan", args, &bytes.Buffer{})
		if err != nil {
			t.Fatal(err)
		}
		if r.settings.Scanner.Review.Provider.Identity().Model != "test-model" {
			t.Fatal("Bedrock provider lost")
		}
	}
	t.Setenv("SCOUT_TEST_ACCESS", "")
	if _, err := parseRequest("scan", append(common, "target"), &bytes.Buffer{}); err == nil {
		t.Fatal("missing explicit access key accepted")
	}
	t.Setenv("SCOUT_TEST_ACCESS", "TESTACCESS123")
	t.Setenv("SCOUT_TEST_SECRET", "")
	if _, err := parseRequest("scan", append(common, "target"), &bytes.Buffer{}); err == nil {
		t.Fatal("missing explicit secret accepted")
	}
	t.Setenv("SCOUT_TEST_SECRET", "fixture-secret-only")
	t.Setenv("SCOUT_TEST_SESSION", "")
	if _, err := parseRequest("scan", append(append([]string(nil), common...), "--llm-aws-session-token-env", "SCOUT_TEST_SESSION", "target"), &bytes.Buffer{}); err == nil {
		t.Fatal("missing explicit session accepted")
	}
}

func TestConfiguredReviewerTokenOverrideRetainsEndpoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scout.json")
	if err := os.WriteFile(path, []byte(`{"review":{"provider":"chat-completions","endpoint":"https://example.invalid/v1/chat/completions","model":"test"},"scan":{"profile":"custom","checks":{"python":false,"yaml":false,"toml":false,"yara":false}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := parseRequest("scan", []string{"--config", path, "--allow-source-upload", "--llm-max-output-tokens", "4096", "target"}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if r.settings.Scanner.Review == nil || r.settings.Scanner.Review.Provider.Identity().Model != "test" || r.settings.Reviewer.Provider.MaxOutputTokens != 4096 ||
		r.settings.Reviewer.Provider.Endpoint != "https://example.invalid/v1/chat/completions" {
		t.Fatal("single budget override lost the configured reviewer")
	}
}

func TestConfiguredReviewerCanBeDisabledBeforeConsentAndCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scout.json")
	if err := os.WriteFile(path, []byte(`{"review":{"provider":"chat-completions","endpoint":"https://example.invalid/v1/chat/completions","model":"test","key_env":"SCOUT_UNAVAILABLE_TEST_KEY"},"scan":{"profile":"review"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCOUT_UNAVAILABLE_TEST_KEY", "")
	r, err := parseRequest("scan", []string{"--config", path, "--review=false", "--profile", "custom", "--checks", "none", "target"}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if r.settings.Scanner.Review != nil || r.settings.Reviewer != nil {
		t.Fatal("disabled reviewer activated")
	}
}

func reducedCommandFlags() []string {
	return []string{"--profile", "custom", "--checks", "patterns"}
}

type brokenMCPInput struct{}

func (brokenMCPInput) Read([]byte) (int, error) { return 0, errors.New("fixture input failed") }

func (brokenMCPInput) Close() error { return nil }

func TestTrustedConfigUsesLiteralParent(t *testing.T) {
	if filepath.Separator != '/' {
		t.Skip("Unix parent traversal")
	}
	dir := t.TempDir()
	child := filepath.Join(dir, "actual", "child")
	if err := os.MkdirAll(child, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "link")
	if err := os.Symlink(child, alias); err != nil {
		t.Skip(err)
	}
	config := alias + "/../cfg.json"
	decoy := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(decoy, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(input, []byte("notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"scan"}, reducedCommandFlags()...)
	args = append(args, "--config", config, "--output", decoy, "--format", "json", input)
	if code := Run(t.Context(), args, io.Discard, io.Discard); code != 2 {
		t.Errorf("missing config accepted, exit=%d", code)
	}
	if b, err := os.ReadFile(decoy); err != nil || string(b) != "{}" {
		t.Fatal("unrelated file overwritten", err)
	}
	actual := filepath.Join(dir, "actual", "cfg.json")
	const data = "{ }\n"
	if err := os.WriteFile(actual, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := readTrusted(config, nil, 1024); err != nil || string(b) != data {
		t.Fatalf("config=%q err=%v", b, err)
	}
	if _, err := readTrusted(config, []string{actual}, 1024); err == nil {
		t.Fatal("accepted protected input as configuration")
	}
}
