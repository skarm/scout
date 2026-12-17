package cli

import (
	"flag"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/commands/compat"
	configfile "github.com/skarm/scout/internal/commands/config"
)

// Build rules from the actual bindings. Embedded scan invocations (discover)
// can provide roots directly instead of registering snapshot input flags.
func (r flagRegistry) rules(cmd string) compat.Rules {
	var rules compat.Rules

	has := func(k string) bool { _, ok := r[k]; return ok }

	group := func(prefix string, except ...string) string {
		var names []string

		for _, k := range slices.Sorted(maps.Keys(r)) {
			if strings.HasPrefix(k, prefix) && !slices.Contains(except, k) && k != flagHelp && k != flagHelpAll {
				names = append(names, "?"+k)
			}
		}

		return strings.Join(names, " ")
	}

	if has("defaults") {
		rules.Exclude("?defaults", group("", flagFormat, "defaults"))
		rules[len(rules)-1].Summary = "--defaults accepts only --" + flagFormat
		rules.Require("?defaults", "defaults=true")
	}

	if has(flagShowConfig) {
		rules.Exclude("show-config=true", "output ?report format=sarif format=markdown format=pretty")
	}

	if has(flagPRHead) {
		rules.Require("?pr-provider ?pr-path", flagPRHead)
	}

	if has(flagAllowDownload) && has(flagGit) {
		download := "download-allow-loopback=true git=true ?download-timeout follow-external=true"
		if has(flagRevision) {
			download += " revision download-sha256"

			rules.Exclude("git=true", flagDownloadSHA256)
		}

		auth := "git-auth-origin git-auth-user git-token-env"

		rules.Require(download+" "+group("git-auth-")+" ?git-token-env", "allow-download=true")
		rules.All("?git-auth-origin ?git-auth-user ?git-token-env", auth)
		rules.Require(group("external-"), "follow-external=true")
	}

	if has(flagChecks) {
		rules.Require("checks=subset", "profile=custom")
	}

	if has(flagReview) {
		rules = append(rules, compat.ReviewRules()...)
		rules.Require(group("llm-")+" ?quality-review allow-source-upload=true", "review=true")
		rules.All("review=true", "llm-endpoint llm-model")
		rules.All("llm-provider=bedrock", "llm-aws-region llm-aws-access-key-env llm-aws-secret-key-env")
		rules.Credentials(flagLLMProvider, group("llm-aws-"), flagLLMAPIKeyEnv)
		rules.Exclude(flagOSVSnapshotDir, "allow-osv-network=true")
		rules.Require("allow-osv-network=true "+group("osv-", flagOSVCache, flagOSVSnapshotDir), "osv=true osv-cache osv-snapshot-dir")
		rules.Exclude(flagRulepack, flagYARA)
		rules.Exclude("checks=without-yara", "rulepack yara")
		rules.Require(flagRulepackSHA256, flagRulepack)
	}

	if has(flagPolicy) {
		rules.Exclude("?policy", group(flagPack))

		rules.Require(flagPolicy, flagConfig)
		rules.Require("pack-key pack-publisher ?pack-version pack-sha256", "pack pack-store")
	}

	if has(flagPack) && cmd != "pack activate" {
		rules.Exclude(flagPack, flagPackStore)
		rules.All("pack pack-store", "pack-key pack-publisher")
		rules.All(flagPack, "pack-version pack-sha256")
	}

	r.commandRules(cmd, &rules)

	return rules
}

func (r flagRegistry) commandRules(cmd string, rules *compat.Rules) {
	has := func(k string) bool { _, ok := r[k]; return ok }

	switch cmd {
	case "knowledge":
		rules.Exclude("mode", "format=yaml")
	case "scan":
		rules.Exclude("?exclude", "?stdin environment=true follow-external=true")
		rules.Exclude("?stdin", "environment=true")
		(*rules)[len(*rules)-1].Hint = "environment analysis requires local paths"
	case "scan --repo":
		rules.Exclude(flagState, flagSaveCandidate)
		rules.Require("state save-candidate history-dir", flagProjectID)
		rules.All("state-key state-envelope", "state state-key state-envelope")
	case "state approve":
		rules.All("", "candidate expected-digest output project-id")
	case "state history":
		rules.All("", "project-id history-dir")
	case "mcp snapshot":
		rules.Require("", flagSourceID)
	case "mcp":
		rules.Require("?origin token-env ?listen", "transport=http")
		rules.Require("transport=http", flagTokenEnv)
	case "discover":
		rules.Exclude("no-project=true", "?project")
		rules.Exclude("scan=true snapshot", "?output ?format")
		rules.Exclude("scan=true", flagSnapshot)
		rules.SingleEnvironment(flagSnapshot)
	case "snapshot create", "snapshot compare", "snapshot inspect":
		if has(flagSnapshot) {
			rules.Require("", flagSnapshot)
		}

		if has(flagRoot) && cmd == "snapshot create" {
			rules.Require("", "?root")
		}

		if has(flagCandidate) {
			rules.Exclude(flagCandidate, "?root empty=true save-candidate")
			rules.Exclude("empty=true", "?root save-candidate")
		}
	case "baseline create", "baseline approve", "baseline renew":
		rules.All("", "from expires")
		rules.Require("", "output dry-run=true")
		rules.Require("format=yaml", "dry-run=true")
	case "pack create":
		rules.All("", "id version yara")
	case "pack import", "pack trial":
		rules.Require("", "pack pack-store")

		if cmd == "pack import" {
			rules.Require("", flagOutput)
		} else {
			rules.Require("", flagReport)
		}
	case "pack inspect":
		rules.All("", "pack-key pack-publisher")
		rules.Require("", "pack-store pack-version")
		rules.Require("", "pack-store pack-sha256")
	case "pack activate", "pack update", "pack rollback", "pack audit":
		rules.All("", "pack-store pack-key pack-publisher")

		if cmd != "pack audit" {
			rules.All("", "pack-version pack-sha256")
			rules.Require("rotate-from-key-sha256", "previous-sha256")
		}

		switch cmd {
		case "pack activate":
			rules.Require("", flagPack)
		case "pack update":
			rules.All("", "allow-network=true source origin download-sha256")
		case "pack rollback":
			rules.Require("", "previous-sha256")
		}
	case "policy shadow":
		rules.All("", "report current trial")
	case "attestation verify":
		rules.All("", "public-key envelope artifact subject")
	case "integrations export":
		rules.All("", "bundle output")
	case "registry fetch":
		rules.Require("", "allow-download=true")
	case "classify":
		rules.All("", "allow-source-upload=true llm-endpoint llm-model")
	}
}

func explicitValues(fs *flag.FlagSet) map[string]string {
	values := map[string]string{}

	fs.Visit(func(f *flag.Flag) {
		value := f.Value.String()
		if items, ok := f.Value.(*repeated); ok {
			value = "single"
			if len(*items) > 1 {
				value = compat.Multiple
			}
		}

		values[f.Name] = value
	})

	return values
}

func inheritedValues(s configfile.Settings) map[string]string {
	values := map[string]string{
		flagProfile: string(s.Scanner.Profile), flagReview: strconv.FormatBool(s.Reviewer != nil),
		flagOSV: strconv.FormatBool(s.Scanner.Vulnerabilities != nil), flagOSVCache: s.OSVCachePath, flagOSVSnapshotDir: s.OSVSnapshotDir,
		flagRulepackSHA256: s.Scanner.Signatures.RulepackSHA256, flagRulepack: s.RulepackPath, flagYARA: s.ExtraRulesPath,
	}
	if s.Reviewer != nil {
		v := s.Reviewer.Provider
		values[flagLLMProvider] = v.Kind
		values[flagLLMEndpoint] = v.Endpoint
		values[flagLLMModel] = v.Model
		values[flagLLMAWSRegion] = v.Region
		values[flagLLMAWSAccessKeyEnv] = v.AccessEnv
		values[flagLLMAWSSecretKeyEnv] = v.SecretEnv
	}

	return values
}

func inheritedKeys() map[string]bool {
	keys := map[string]bool{}
	for k := range inheritedValues(configfile.Settings{Reviewer: &configfile.Reviewer{}}) {
		keys[k] = true
	}

	return keys
}

func (p argvPatch) validateOptions(s configfile.Settings) error {
	if p.explicit[flagReview] == "false" {
		s.Reviewer = nil
	}

	values := inheritedValues(s)
	if s.Scanner.Checks != nil && (p.explicit[flagProfile] == "" || p.explicit[flagProfile] == "custom") {
		values[flagChecks] = (&checkSelection{value: *s.Scanner.Checks}).String()
	}
	// Presence tests (including explicit false) apply to the invocation only.
	maps.Copy(values, p.explicit)

	return p.rules.ValidateMerged(values, p.explicit, "--")
}
