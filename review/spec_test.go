package review_test

import (
	"strings"
	"testing"

	"github.com/skarm/scout/review"
)

func TestProviderSpecValidationPrecedesCredentialLookup(t *testing.T) {
	spec := review.DefaultProviderSpec()
	spec.Kind, spec.Endpoint, spec.Model = "bedrock", "https://example.invalid/model/test/invoke", "test"
	spec.Region, spec.AccessEnv, spec.SecretEnv = "us-east-1", "ACCESS", "BAD-NAME"
	calls := 0
	if _, err := spec.Build(func(string) (string, bool) { calls++; return "fixture-value", true }); err == nil || calls != 0 {
		t.Fatalf("invalid name reached credential lookup: calls=%d err=%v", calls, err)
	}
	spec.SecretEnv = "SECRET"
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatal("passive validation accessed credentials")
	}
}

func TestProviderSpecBuildUsesOnlyExplicitEnvironmentNames(t *testing.T) {
	spec := review.DefaultProviderSpec()
	spec.Endpoint, spec.Model, spec.KeyEnv = "https://example.invalid/v1/chat/completions", "test", "EXPLICIT_KEY"
	calls := 0
	provider, err := spec.Build(func(name string) (string, bool) { calls++; return "fixture-key", name == "EXPLICIT_KEY" })
	if err != nil || calls != 1 || provider.Identity().Model != "test" {
		t.Fatalf("provider=%v calls=%d err=%v", provider, calls, err)
	}
	if _, err := spec.Build(nil); err == nil {
		t.Fatal("missing lookup silently discovered credentials")
	}
}

func TestProviderHeaderCredentials(t *testing.T) {
	chat := httpOptions("https://example.invalid/v1/chat/completions")
	bedrock := review.MessagesOptions{
		HTTPOptions:     httpOptions("https://example.invalid/model/fixture-model/invoke"),
		Transport:       review.ProviderBedrock,
		Region:          "us-east-1",
		AccessKeyID:     "FIXTUREKEY",
		SecretAccessKey: "fixture-secret",
	}
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{"", true},
		{"a\tb", true},
		{"a b", true},
		{"a~b", true},
		{"a\x80b", true},
		{"a\x01b", false},
		{"a\x1fb", false},
		{"a\x7fb", false},
		{"a\rb", false},
		{strings.Repeat("x", 8192), true},
		{strings.Repeat("x", 8193), false},
	} {
		chat.APIKey, bedrock.SessionToken = tc.value, tc.value
		if _, err := review.NewHTTP(chat); (err == nil) != tc.valid {
			t.Errorf("API key %q: %v, want valid=%t", tc.value, err, tc.valid)
		}
		if _, err := review.NewMessages(bedrock); (err == nil) != tc.valid {
			t.Errorf("session token %q: %v, want valid=%t", tc.value, err, tc.valid)
		}
	}

	bedrock.SessionToken = ""
	bedrock.SecretAccessKey = "fixture\x7fsecret"
	if _, err := review.NewMessages(bedrock); err != nil {
		t.Errorf("header restrictions applied to the signing secret: %v", err)
	}
}
