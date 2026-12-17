package config_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v5"

	"github.com/skarm/scout/internal/commands/config"

	"github.com/skarm/scout"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/report"
	"github.com/skarm/scout/review"
)

func TestDefaultsAndPartialMerge(t *testing.T) {
	got, err := parseResolved([]byte(`{}`), config.Grants{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Scanner, scout.DefaultOptions()) || got.Policy.FailAt != report.High {
		t.Fatalf("defaults changed: %#v", got)
	}
	got, err = parseResolved([]byte(`{"policy":{"baseline":"approvals.json","allow_globs":true,"review_below_threshold":true,"fail_on":"critical"},"signatures":{"rules_file":"extra.yar","timeout":"2s"},"scan":{"profile":"custom","checks":{"python":false},"harness":"codex"},"execution":{"workers":7,"timeout":"45s"}}`), config.Grants{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Scanner.Concurrency != (scout.Concurrency{Targets: 1, Workers: 7}) || got.Scanner.Limits.Timeout != 45*time.Second || got.Scanner.Harness.Host != "codex" {
		t.Fatalf("partial defaults lost: %#v", got.Scanner)
	}
	if got.Scanner.Checks == nil || *got.Scanner.Checks != (scout.Checks{
		Patterns: true,
		YAML:     true,
		TOML:     true,
		YARA:     true,
	}) {
		t.Fatalf("checks patch not merged: %#v", got.Scanner.Checks)
	}
	if got.Policy.FailAt != report.Critical || !got.Policy.AllowGlobs || !got.Policy.ReviewBelowThreshold || got.BaselinePath != "approvals.json" || got.ExtraRulesPath != "extra.yar" || got.Scanner.Signatures.Timeout != 2*time.Second {
		t.Fatalf("policy/signature settings lost: %#v", got)
	}
}

func TestStrictConfigurationBoundary(t *testing.T) {
	for name, input := range map[string]string{
		"unknown":           `{"secret":"never"}`,
		"unknown nested":    `{"limits":{"max_file_byte":1}}`,
		"case alias":        `{"Scan":{}}`,
		"nested case alias": `{"policy":{"Fail_On":"high"}}`,
		"duplicate":         `{"scan":{},"scan":{}}`,
		"nested duplicate":  `{"execution":{"workers":2,"workers":3}}`,
		"escaped duplicate": `{"policy":{"fail_on":"high","fail_\u006fn":"low"}}`,
		"trailing":          `{} {}`,
		"null":              `{"policy":null}`,
		"wrong type":        `{"execution":{"workers":"2"}}`,
		"fractional budget": `{"limits":{"service_requests":1.5}}`,
		"negative unsigned": `{"limits":{"analysis":{"operations":-1}}}`,
		"oversized":         strings.Repeat(" ", jsonconfig.MaxBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := parseResolved([]byte(input), config.Grants{}, nil); err == nil || !reflect.DeepEqual(got, config.Settings{}) {
				t.Fatalf("invalid config accepted or returned partial settings: %#v %v", got, err)
			}
		})
	}
}

func TestEveryBudgetPatchPreservesExplicitZero(t *testing.T) {
	input := `{"limits":{"per_target_entries":0,"per_target_files":0,"file_size":0,"per_target_size":0,"archive_size":0,"path_size":0,"depth":0,"extract":{"depth":0,"objects":0,"entries":0,"object_size":0,"size":0},"analysis":{"operations":0,"matches_per_rule":0,"findings":0},"size":0,"extracted_size":0,"files":0,"entries":0,"service_requests":0},"execution":{"workers":0,"target_workers":0,"parser_timeout":"1s"}}`
	got, err := parseResolved([]byte(input), config.Grants{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := scout.Limits{Analysis: scout.AnalysisLimits{ParserTimeout: time.Second}, Timeout: 2 * time.Minute}
	if got.Scanner.Limits != want || got.Scanner.Concurrency != (scout.Concurrency{}) {
		t.Fatalf("explicit zero replaced with default: %#v", got.Scanner)
	}
}

func TestServiceGrantsAndOfflineCache(t *testing.T) {
	if _, err := parseResolved([]byte(`{"download":{"timeout":"10s"}}`), config.Grants{}, nil); err == nil {
		t.Fatal("download config granted its own network access")
	}
	got, err := parseResolved([]byte(`{"download":{"timeout":"10s","allow_loopback":true},"vulnerabilities":{"cache":"missing-file.json","endpoint":"https://api.osv.dev/v1/querybatch","max_requests":5}}`), config.Grants{Download: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Scanner.Download == nil || !got.Scanner.Download.Enabled || !got.Scanner.Download.AllowLoopback || got.Scanner.Download.Timeout != 10*time.Second || got.OSVCachePath != "missing-file.json" || got.Scanner.Vulnerabilities == nil || got.Scanner.Vulnerabilities.AllowNetwork || len(got.Scanner.Vulnerabilities.Offline) != 0 || got.Scanner.Vulnerabilities.MaxRequests != 5 {
		t.Fatalf("grants/cache not preserved: %#v", got)
	}
	got, err = parseResolved([]byte(`{"vulnerabilities":{}}`), config.Grants{
		VulnerabilityNetwork: true,
		Download:             true,
	}, nil)
	if err != nil || got.Scanner.Vulnerabilities == nil || !got.Scanner.Vulnerabilities.AllowNetwork || got.Scanner.Download == nil {
		t.Fatalf("explicit grants not honored: %#v %v", got, err)
	}
	got, err = parseResolved([]byte(`{"vulnerabilities":{}}`), config.Grants{}, nil)
	if err != nil || got.Scanner.Vulnerabilities == nil || got.Scanner.Vulnerabilities.AllowNetwork {
		t.Fatalf("bundled advisories should work without granting network: %#v %v", got, err)
	}
	if _, err := parseResolved([]byte(`{"vulnerabilities":{"endpoint":"file:///tmp/osv"}}`), config.Grants{}, nil); err == nil {
		t.Fatal("invalid OSV endpoint accepted without a network grant")
	}
}

func TestReviewConsentPrecedesCredentialLookup(t *testing.T) {
	input := []byte(`{"review":{"provider":"chat-completions","endpoint":"https://example.com/v1/chat/completions","model":"model-v1","key_env":"SCOUT_REVIEW_KEY","quality":true,"max_requests":3,"max_input_bytes":65536,"timeout":"8s"},"scan":{"profile":"review"}}`)
	calls := 0
	lookup := func(name string) (string, bool) {
		calls++
		if name != "SCOUT_REVIEW_KEY" {
			t.Fatalf("wrong credential environment name %q", name)
		}
		return "test-key", true
	}
	if _, err := parseResolved(input, config.Grants{}, lookup); err == nil || calls != 0 {
		t.Fatalf("review touched environment before consent: calls=%d err=%v", calls, err)
	}
	got, err := parseResolved(input, config.Grants{SourceUpload: true}, lookup)
	if err != nil || calls != 1 {
		t.Fatalf("review configuration: calls=%d err=%v", calls, err)
	}
	if _, ok := got.Scanner.Review.Provider.(*review.HTTPProvider); !ok {
		t.Fatalf("wrong provider: %T", got.Scanner.Review.Provider)
	}
	ro := got.Scanner.Review.Settings
	if !ro.Enabled || !ro.AllowSourceUpload || !ro.QualityPolicy || ro.Timeout != 8*time.Second || ro.MaxRequests != 3 || ro.MaxInputBytes != 65536 || ro.MaxResponseBytes != 64<<10 {
		t.Fatalf("review patch/defaults lost: %#v", ro)
	}
	got.Reviewer.Settings.MaxRequests = -1
	if err := got.Resolve(lookup); err == nil || calls != 1 {
		t.Fatalf("invalid override reached lookup: calls=%d err=%v", calls, err)
	}
}

func TestReviewProviderValidation(t *testing.T) {
	for _, provider := range []string{"anthropic", "anthropic-proxy"} {
		got, err := parseResolved([]byte(`{"review":{"provider":"`+provider+`","endpoint":"https://example.com/v1/messages","model":"model-v1"}}`), config.Grants{SourceUpload: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := got.Scanner.Review.Provider.(*review.MessagesProvider); !ok {
			t.Fatalf("wrong messages provider: %T", got.Scanner.Review.Provider)
		}
	}
	for name, patch := range map[string]string{
		"missing provider":            `"endpoint":"https://example.com","model":"m"`,
		"unknown provider":            `"provider":"shell","endpoint":"https://example.com","model":"m"`,
		"bedrock missing credentials": `"provider":"bedrock","endpoint":"https://example.com","model":"m"`,
		"malformed endpoint":          `"provider":"chat-completions","endpoint":"http://example.com","model":"m"`,
		"missing model":               `"provider":"chat-completions","endpoint":"https://example.com"`,
		"unset key":                   `"provider":"chat-completions","endpoint":"https://example.com","model":"m","key_env":"ABSENT"`,
		"literal key":                 `"provider":"chat-completions","endpoint":"https://example.com","model":"m","api_key":"secret"`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseResolved([]byte(`{"review":{`+patch+`}}`), config.Grants{SourceUpload: true}, func(string) (string, bool) { return "", false })
			if err == nil {
				t.Fatal("malformed provider accepted")
			}
			if strings.Contains(err.Error(), "secret") {
				t.Fatal("error contains raw credentials")
			}
		})
	}
}

func TestReviewLoopbackAndCredentialBoundary(t *testing.T) {
	base := `{"review":{"provider":"chat-completions","endpoint":"http://127.0.0.1:1/v1/chat/completions","model":"model-v1"`
	if _, err := parseResolved([]byte(base+`}}`), config.Grants{SourceUpload: true}, nil); err == nil {
		t.Fatal("loopback permission inferred from source-upload consent")
	}
	if _, err := parseResolved([]byte(base+`,"allow_loopback":true}}`), config.Grants{SourceUpload: true}, nil); err != nil {
		t.Fatalf("explicit loopback provider config rejected: %v", err)
	}
	calls := 0
	lookup := func(string) (string, bool) { calls++; return "raw-key\nmalicious", true }
	if _, err := parseResolved([]byte(base+`,"allow_loopback":true,"key_env":"BAD-NAME"}}`), config.Grants{SourceUpload: true}, lookup); err == nil || calls != 0 {
		t.Fatalf("invalid key name reached environment: calls=%d err=%v", calls, err)
	}
	if _, err := parseResolved([]byte(base+`,"allow_loopback":true,"key_env":"KEY"}}`), config.Grants{SourceUpload: true}, lookup); err == nil || strings.Contains(err.Error(), "raw-key") {
		t.Fatalf("invalid credential accepted or echoed: %v", err)
	}
}

func TestBedrockConsentAndExplicitCredentials(t *testing.T) {
	const input = `{"review":{"provider":"bedrock","endpoint":"https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.test-v1:0/invoke","model":"anthropic.test-v1:0","aws_region":"us-east-1","access_key_env":"SCOUT_BEDROCK_ACCESS","secret_key_env":"SCOUT_BEDROCK_SECRET","session_token_env":"SCOUT_BEDROCK_SESSION","timeout":"8s"},"scan":{"profile":"review"}}`
	values := map[string]string{
		"SCOUT_BEDROCK_ACCESS":  "ACCESSKEY12345",
		"SCOUT_BEDROCK_SECRET":  "scout-secret-test-value",
		"SCOUT_BEDROCK_SESSION": "session-test-value",
	}
	var calls []string
	lookup := func(name string) (string, bool) {
		calls = append(calls, name)
		value, ok := values[name]
		return value, ok
	}
	if got, err := parseResolved([]byte(input), config.Grants{}, lookup); err == nil || !strings.Contains(err.Error(), "source-upload grant") || len(calls) != 0 || !reflect.DeepEqual(got, config.Settings{}) {
		t.Fatalf("consent boundary: lookups=%v err=%v", calls, err)
	}
	got, err := parseResolved([]byte(input), config.Grants{SourceUpload: true}, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(calls, []string{"SCOUT_BEDROCK_ACCESS", "SCOUT_BEDROCK_SECRET", "SCOUT_BEDROCK_SESSION"}) {
		t.Fatalf("unexpected credential lookups: %v", calls)
	}
	provider, ok := got.Scanner.Review.Provider.(*review.MessagesProvider)
	if !ok {
		t.Fatalf("wrong Bedrock provider: %T", got.Scanner.Review.Provider)
	}
	expected, err := review.NewMessages(review.MessagesOptions{
		HTTPOptions: review.HTTPOptions{
			Endpoint:         "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.test-v1:0/invoke",
			Model:            "anthropic.test-v1:0",
			Timeout:          8 * time.Second,
			MaxOutputTokens:  2048,
			MaxResponseBytes: 64 << 10,
		},
		Transport:       "bedrock",
		Region:          "us-east-1",
		AccessKeyID:     values["SCOUT_BEDROCK_ACCESS"],
		SecretAccessKey: values["SCOUT_BEDROCK_SECRET"],
		SessionToken:    values["SCOUT_BEDROCK_SESSION"],
	})
	if err != nil {
		t.Fatal(err)
	}
	identity := provider.Identity()
	if identity != expected.Identity() || identity.Provider != "bedrock-messages-json" || identity.EndpointSHA256 == "" || identity.SettingsSHA256 == "" {
		t.Fatalf("Bedrock transport identity lost: %+v", identity)
	}
	if !got.Scanner.Review.Settings.Enabled || !got.Scanner.Review.Settings.AllowSourceUpload || got.Scanner.Review.Settings.Timeout != 8*time.Second {
		t.Fatal("review grant or limits lost")
	}
	values["SCOUT_BEDROCK_ACCESS"] = "ROTATEDKEY12345"
	values["SCOUT_BEDROCK_SECRET"] = "rotated-secret-test-value"
	values["SCOUT_BEDROCK_SESSION"] = "rotated-session-test-value"
	rotated, err := parseResolved([]byte(input), config.Grants{SourceUpload: true}, lookup)
	if err != nil || rotated.Scanner.Review.Provider.Identity() != identity {
		t.Fatalf("identity includes credential material: %v", err)
	}
	encoded, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range values {
		if strings.Contains(string(encoded), secret) {
			t.Fatal("identity exposes credentials")
		}
	}
}

func TestBedrockCredentialFailuresNeverUseAmbientCredentials(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AMBIENTKEY12345")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "ambient-secret-test-value")
	t.Setenv("AWS_SESSION_TOKEN", "ambient-session-test-value")
	const base = `{"review":{"provider":"bedrock","endpoint":"https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.test-v1:0/invoke","model":"anthropic.test-v1:0"`
	for _, tc := range []struct {
		name, patch string
		missing     bool
		lookups     []string
	}{
		{
			name:    "missing region",
			patch:   `,"access_key_env":"ACCESS","secret_key_env":"SECRET"`,
			missing: false,
			lookups: nil,
		},
		{
			name:    "missing access name",
			patch:   `,"aws_region":"us-east-1","secret_key_env":"SECRET"`,
			missing: false,
			lookups: nil,
		},
		{
			name:    "missing secret name",
			patch:   `,"aws_region":"us-east-1","access_key_env":"ACCESS"`,
			missing: false,
			lookups: nil,
		},
		{
			name:    "empty access name",
			patch:   `,"aws_region":"us-east-1","access_key_env":"","secret_key_env":"SECRET"`,
			missing: false,
			lookups: nil,
		},
		{
			name:    "invalid secret name",
			patch:   `,"aws_region":"us-east-1","access_key_env":"ACCESS","secret_key_env":"BAD-NAME"`,
			missing: false,
			lookups: nil,
		},
		{
			name:    "unavailable values",
			patch:   `,"aws_region":"us-east-1","access_key_env":"ACCESS","secret_key_env":"SECRET"`,
			missing: true,
			lookups: []string{"ACCESS"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			lookup := func(name string) (string, bool) {
				calls = append(calls, name)
				if tc.missing {
					return "", false
				}
				if name != "ACCESS" {
					t.Fatalf("invalid environment name looked up: %q", name)
				}
				return "ACCESSKEY12345", true
			}
			if got, err := parseResolved([]byte(base+tc.patch+`}}`), config.Grants{SourceUpload: true}, lookup); err == nil || !reflect.DeepEqual(got, config.Settings{}) {
				t.Fatalf("invalid explicit credentials accepted: %v", err)
			}
			if !slices.Equal(calls, tc.lookups) {
				t.Fatalf("credential boundary changed: got %v want %v", calls, tc.lookups)
			}
		})
	}
	const complete = `,"aws_region":"us-east-1","access_key_env":"ACCESS","secret_key_env":"SECRET"`
	if _, err := parseResolved([]byte(base+complete+`}}`), config.Grants{SourceUpload: true}, nil); err == nil {
		t.Fatal("ambient AWS environment used without explicit lookup")
	}
	lookup := func(name string) (string, bool) {
		switch name {
		case "ACCESS":
			return "ACCESSKEY12345", true
		case "SECRET":
			return "scout-secret-test-value", true
		default:
			return "", false
		}
	}
	if _, err := parseResolved([]byte(base+complete+`}}`), config.Grants{SourceUpload: true}, lookup); err != nil {
		t.Fatalf("optional session token required: %v", err)
	}
	if _, err := parseResolved([]byte(base+complete+`,"session_token_env":"MISSING"}}`), config.Grants{SourceUpload: true}, lookup); err == nil {
		t.Fatal("explicit missing session token ignored")
	}
}

func TestReviewRejectsUnexpectedAWSFieldsBeforeLookup(t *testing.T) {
	for _, provider := range []string{"chat-completions", "anthropic", "anthropic-proxy"} {
		for _, field := range []string{"aws_region", "access_key_env", "secret_key_env", "session_token_env"} {
			t.Run(provider+"/"+field, func(t *testing.T) {
				input := `{"review":{"provider":"` + provider + `","endpoint":"https://example.com/v1/messages","model":"model-v1","` + field + `":""}}`
				calls := 0
				lookup := func(string) (string, bool) { calls++; return "scout-test-key", true }
				if got, err := parseResolved([]byte(input), config.Grants{SourceUpload: true}, lookup); err == nil || calls != 0 || !reflect.DeepEqual(got, config.Settings{}) {
					t.Fatalf("unexpected AWS field accepted: lookups=%d err=%v", calls, err)
				}
			})
		}
	}
	input := `{"review":{"provider":"bedrock","endpoint":"https://bedrock-runtime.us-east-1.amazonaws.com/model/m/invoke","model":"m","aws_region":"us-east-1","access_key_env":"ACCESS","secret_key_env":"SECRET","key_env":"KEY"}}`
	calls := 0
	lookup := func(string) (string, bool) { calls++; return "scout-test-key", true }
	if _, err := parseResolved([]byte(input), config.Grants{SourceUpload: true}, lookup); err == nil || calls != 0 {
		t.Fatalf("Bedrock API key accepted or looked up: calls=%d err=%v", calls, err)
	}
}

func TestInvalidDurationsProfilesAndPolicy(t *testing.T) {
	// A valid control at the limit ensures that an unknown field or a
	// missing service setting cannot make a duration test pass.
	grants := config.Grants{Download: true, SourceUpload: true}
	for _, tc := range []struct {
		name, input, limit, over string
	}{
		{"scan", `{"execution":{"timeout":"VALUE"}}`, "10m", "11m"},
		{"parser", `{"execution":{"parser_timeout":"VALUE"}}`, "10s", "11s"},
		{"signatures", `{"signatures":{"timeout":"VALUE"}}`, "10s", "11s"},
		{"download", `{"download":{"timeout":"VALUE"}}`, "2m", "3m"},
		{"review", `{"review":{"provider":"chat-completions","endpoint":"https://example.invalid/review","model":"fixture","timeout":"VALUE"}}`, "2m", "3m"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parse := func(value string) error {
				_, err := config.Parse([]byte(strings.Replace(tc.input, "VALUE", value, 1)), grants)
				return err
			}
			if err := parse(tc.limit); err != nil {
				t.Fatalf("limit %s: %v", tc.limit, err)
			}
			for _, value := range []string{"tomorrow", "0s", "-1s", tc.over} {
				if err := parse(value); err == nil || !strings.Contains(err.Error(), "invalid config duration") {
					t.Errorf("timeout %q: expected duration error, got %v", value, err)
				}
			}
		})
	}

	for _, patch := range []string{
		`"scan":{"harness":"unknown"}`, `"scan":{"profile":"unknown"}`, `"scan":{"profile":"custom"}`,
		`"scan":{"checks":{"python":false}}`, `"policy":{"fail_on":"unknown"}`,
	} {
		if _, err := parseResolved([]byte(`{`+patch+`}`), grants, nil); err == nil {
			t.Fatalf("bad option accepted: %s", patch)
		}
	}
}

func TestRemotePinsAreExplicitAndValidated(t *testing.T) {
	revision := strings.Repeat("a", 40)
	checksum := strings.Repeat("b", 64)
	got, err := parseResolved([]byte(`{"remote_pins":{"https://github.com/example/repo":{"revision":"`+revision+`","sha256":"`+checksum+`"}}}`), config.Grants{}, nil)
	if err != nil || got.RemotePins["https://github.com/example/repo"] != (scout.RemotePin{
		Revision: revision,
		SHA256:   checksum,
	}) {
		t.Fatalf("remote pin lost: %#v %v", got.RemotePins, err)
	}
	for _, pins := range []string{`{"file:///tmp/input":{"sha256":"` + checksum + `"}}`, `{"https://example.com":{}}`, `{"https://example.com":{"revision":"main"}}`, `{"https://example.com":{"sha256":"short"}}`, `{"https://example.com":{"sha256":"` + checksum + `","unknown":true}}`} {
		if _, err := parseResolved([]byte(`{"remote_pins":`+pins+`}`), config.Grants{}, nil); err == nil {
			t.Fatalf("bad remote pin accepted: %s", pins)
		}
	}
}

func TestParseKeepsReviewerPassiveUntilResolve(t *testing.T) {
	settings, err := config.Parse([]byte(`{"review":{"provider":"chat-completions","endpoint":"https://example.invalid/v1/chat/completions","model":"test","key_env":"EXPLICIT_KEY"}}`), config.Grants{SourceUpload: true})
	if err != nil {
		t.Fatal(err)
	}
	if settings.Scanner.Review != nil || settings.Reviewer == nil || settings.Reviewer.Provider.KeyEnv != "EXPLICIT_KEY" {
		t.Fatal("parsing resolved or lost provider configuration")
	}
	calls := 0
	if err := settings.Resolve(func(name string) (string, bool) { calls++; return "fixture-key", name == "EXPLICIT_KEY" }); err != nil || calls != 1 || settings.Scanner.Review == nil {
		t.Fatalf("resolution calls=%d err=%v", calls, err)
	}
}

func parseResolved(data []byte, grants config.Grants, lookup func(string) (string, bool)) (config.Settings, error) {
	settings, err := config.Parse(data, grants)
	if err == nil {
		err = settings.Resolve(lookup)
	}
	if err != nil {
		return config.Settings{}, err
	}
	return settings, nil
}

func TestVersionedRulepackSettingsArePassive(t *testing.T) {
	pin := strings.Repeat("a", 64)
	doc := `{"signatures":{"rulepack_file":"DO_NOT_OPEN.json","rulepack_sha256":"` + pin + `"}}`
	settings, err := config.Parse([]byte(doc), config.Grants{})
	if err != nil || settings.RulepackPath != "DO_NOT_OPEN.json" || settings.Scanner.Signatures.RulepackSHA256 != pin || len(settings.Scanner.Signatures.Rulepack) != 0 || settings.ExtraRulesPath != "" {
		t.Fatalf("rulepack paths/data resolved during passive parse: %+v error=%v", settings, err)
	}
	for _, bad := range []string{
		strings.Replace(doc, "rulepack_file", "Rulepack_file", 1),
		strings.Replace(doc, "rulepack_sha256", "rulepack_SHA256", 1),
		strings.Replace(doc, `"DO_NOT_OPEN.json"`, "null", 1),
		strings.Replace(doc, `"DO_NOT_OPEN.json"`, "123", 1),
	} {
		if _, err := config.Parse([]byte(bad), config.Grants{}); err == nil {
			t.Fatal("ambiguous package settings accepted")
		}
	}
}

func TestBudgetPrecedenceAndSources(t *testing.T) {
	settings := config.DefaultSettings()
	settings.ExpandBudgets(18000, 0, 0, nil)
	l := settings.Scanner.Limits
	if l.Capture.MaxFiles != 18000 || l.MaxCaptureFiles != 18000 || l.MaxCaptureEntries != 36000 || l.Capture.MaxEntries != 36000 {
		t.Fatalf("implicit entry limits: %+v", l)
	}
	s, err := config.Parse([]byte(`{"scan":{"coverage":"selected"},"limits":{"files":40,"entries":80,"size":8192,"per_target_files":8},"output":{"format":"markdown"},"repository":{"files":"activation","changes":"all"}}`), config.Grants{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Format != "markdown" || s.Files != "activation" || s.Changes != "all" {
		t.Fatal("lost output or repository selection")
	}
	flags := map[string]bool{"max-files": true, "max-entries": true, "max-size": true, "workers": true}
	s.ExpandBudgets(50, 60, 4096, flags)
	l = s.Scanner.Limits
	if l.MaxCaptureFiles != 40 || l.Capture.MaxFiles != 8 || l.MaxCaptureEntries != 60 || l.Capture.MaxEntries != 60 || l.MaxCaptureBytes != 4096 || l.Capture.MaxTotalBytes != 4096 || l.Capture.MaxFileBytes != 4096 {
		t.Fatalf("merged budget: %+v", l)
	}
	sources := s.OptionSources(flags)
	for key, want := range map[string]string{"max_files": "config", "max_entries": "cli", "max_size": "cli", "workers": "cli", "coverage": "config", "profile": "default", "per_target_entries": "derived", "per_target_files": "config"} {
		if sources[key] != want {
			t.Errorf("%s source=%q, want %q", key, sources[key], want)
		}
	}
}

func TestImplicitFileCountsRespectEntryLimits(t *testing.T) {
	s := config.DefaultSettings()
	s.ExpandBudgets(0, 12, 1024, nil)
	s.BoundImplicitFiles(false, false)
	l := s.Scanner.Limits
	if l.Capture.MaxFiles != 12 || l.MaxCaptureFiles != 12 || l.MaxCaptureBytes != 1024 {
		t.Fatalf("implicit counts: %+v", l)
	}
}

func TestPolicyOnlyAndDocumentValidation(t *testing.T) {
	p, path, err := config.ParsePolicy([]byte(`{"policy":{"baseline":"sample.json","fail_on":"critical"},"execution":{"timeout":"invalid"}}`))
	if err != nil || p.FailAt != report.Critical || path != "sample.json" {
		t.Fatalf("policy only: %+v %q %v", p, path, err)
	}
	if _, _, err := config.ParsePolicy([]byte("{")); err == nil {
		t.Fatal("accepted malformed policy")
	}
	for _, input := range []string{`{"repository":{"files":"unknown"}}`, `{"repository":{"changes":"unknown"}}`, `{"output":{"format":"unknown"}}`} {
		if _, err := config.Parse([]byte(input), config.Grants{}); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
}

func TestDefaultConfigMatchesSchema(t *testing.T) {
	data, err := json.Marshal(config.Schema())
	if err != nil {
		t.Fatal(err)
	}
	schema, err := jsonschema.CompileString("config.json", string(data))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		doc   string
		valid bool
	}{
		{`{}`, true},
		{`{"limits":{"size":"2MiB"},"scan":{"profile":"custom","checks":{"python":false}}}`, true},
		{`{"scan":{"profile":"custom"}}`, false},
		{`{"limits":{"size":"2MBs"}}`, false},
	} {
		var value any
		if err := json.Unmarshal([]byte(tc.doc), &value); err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(value); (err == nil) != tc.valid {
			t.Errorf("%s: %v", tc.doc, err)
		}
	}
}

func TestConfiguredBudgetWithoutFlags(t *testing.T) {
	s, err := config.Parse([]byte(`{"limits":{"files":5,"entries":10,"size":128}}`), config.Grants{})
	if err != nil {
		t.Fatal(err)
	}
	s.ExpandBudgets(0, 0, 0, nil)
	c := s.Scanner.Limits.Capture
	if c.MaxFiles != 5 || c.MaxEntries != 10 || c.MaxFileBytes != 128 || c.MaxTotalBytes != 128 {
		t.Fatalf("configured limits: %+v", c)
	}
}

func TestInvalidReviewerBudget(t *testing.T) {
	_, err := config.Parse([]byte(`{"review":{"provider":"chat-completions","endpoint":"https://example.invalid","model":"fixture","max_requests":-1}}`), config.Grants{SourceUpload: true})
	if err == nil || !strings.Contains(err.Error(), "invalid review limits") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestYAMLByteLimits(t *testing.T) {
	s, err := config.Parse([]byte("limits:\n  size: 2MiB\n  file_size: 1MB\n"), config.Grants{})
	if err != nil || s.Scanner.Limits.MaxCaptureBytes != 2<<20 || s.Scanner.Limits.Capture.MaxFileBytes != 1000000 {
		t.Fatalf("limits: %+v %v", s.Scanner.Limits, err)
	}
}
