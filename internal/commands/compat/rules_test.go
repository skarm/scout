package compat_test

import (
	"slices"
	"testing"

	"github.com/skarm/scout/internal/commands/compat"
)

func TestExplicitCredentialConflictAfterMerge(t *testing.T) {
	var rules compat.Rules
	rules.Credentials("provider", "aws", "key")
	inherited := map[string]string{"provider": "bedrock", "aws": "configured"}
	if err := rules.ValidateMerged(inherited, nil, "--"); err != nil {
		t.Fatal(err)
	}
	if err := rules.ValidateMerged(inherited, map[string]string{"key": ""}, "--"); err == nil {
		t.Fatal("explicit empty credential key did not conflict with bedrock")
	}
	if err := rules.Validate(map[string]string{"aws": "configured"}, ""); err == nil {
		t.Fatal("accepted AWS settings without the required provider")
	}
}

func TestReviewAndTransitiveGrants(t *testing.T) {
	rules := compat.ReviewRules()
	values := map[string]string{"profile": "review", "review": "true", "allow-source-upload": "false"}
	if err := rules.Validate(values, "--"); err == nil {
		t.Fatal("explicit false granted upload permission")
	}
	values["allow-source-upload"] = "true"
	if err := rules.Validate(values, "--"); err != nil {
		t.Fatal(err)
	}
	rules.Require("allow-source-upload=true", "profile=review")
	rules.Require("optional", "review=true alternative")
	got := rules.Implications()([]string{"allow-source-upload=true"})
	if !slices.Equal(got, []string{"allow-source-upload=true", "review=true", "profile=review"}) {
		t.Fatalf("unexpected implications through cycle and alternatives: %v", got)
	}
}

func TestCheckPredicatesUseCompleteNames(t *testing.T) {
	if compat.CheckSelectionMatches(compat.StaticChecks, "subset") ||
		!compat.CheckSelectionMatches("python,notyara", "without-yara") ||
		compat.CheckSelectionMatches("python,yara", "without-yara") {
		t.Fatal("check names were not matched as complete list entries")
	}
}
