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
			if strings.HasPrefix(k, prefix) && !slices.Contains(except, k) && k != "help" && k != "help-all" {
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

	if has("show-config") {
		rules.Exclude("show-config=true", "output ?report format=sarif format=markdown format=pretty")
	}

	if has(flagPRHead) {
		rules.Require("?pr-provider ?pr-path", "pr-head")
	}

	if has(flagAllowDownload) && has(flagGit) {
		download := "download-allow-loopback=true git=true ?download-timeout follow-external=true"
		if has(flagRevision) {
			download += " revision download-sha256"

			rules.Exclude("git=true", "download-sha256")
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
		rules.Credentials("llm-provider", group("llm-aws-"), "llm-api-key-env")
		rules.Exclude("osv-snapshot-dir", "allow-osv-network=true")
		rules.Require("allow-osv-network=true "+group("osv-", "osv-cache", "osv-snapshot-dir"), "osv=true osv-cache osv-snapshot-dir")
		rules.Exclude("rulepack", "yara")
		rules.Exclude("checks=without-yara", "rulepack yara")
		rules.Require("rulepack-sha256", "rulepack")
	}

	if has("policy") {
		rules.Exclude("?policy", group("pack"))

		rules.Require("policy", "config")
		rules.Require("pack-key pack-publisher ?pack-version pack-sha256", "pack pack-store")
	}

	if has("pack") && cmd != "pack activate" {
		rules.Exclude("pack", "pack-store")
		rules.All("pack pack-store", "pack-key pack-publisher")
		rules.All("pack", "pack-version pack-sha256")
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
		rules.Exclude("state", "save-candidate")
		rules.Require("state save-candidate history-dir", "project-id")
		rules.All("state-key state-envelope", "state state-key state-envelope")
	case "state approve":
		rules.All("", "candidate expected-digest output project-id")
	case "state history":
		rules.All("", "project-id history-dir")
	case "mcp snapshot":
		rules.Require("", "source-id")
	case "mcp":
		rules.Require("?origin token-env ?listen", "transport=http")
		rules.Require("transport=http", "token-env")
	case "discover":
		rules.Exclude("no-project=true", "?project")
		rules.Exclude("scan=true snapshot", "?output ?format")
		rules.Exclude("scan=true", "snapshot")
		rules.SingleEnvironment("snapshot")
	case "snapshot create", "snapshot compare", "snapshot inspect":
		if has(flagSnapshot) {
			rules.Require("", "snapshot")
		}

		if has(flagRoot) && cmd == "snapshot create" {
			rules.Require("", "?root")
		}

		if has(flagCandidate) {
			rules.Exclude("candidate", "?root empty=true save-candidate")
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
			rules.Require("", "output")
		} else {
			rules.Require("", "report")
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
			rules.Require("", "pack")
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
		"profile": string(s.Scanner.Profile), "review": strconv.FormatBool(s.Reviewer != nil),
		"osv": strconv.FormatBool(s.Scanner.Vulnerabilities != nil), "osv-cache": s.OSVCachePath, "osv-snapshot-dir": s.OSVSnapshotDir,
		"rulepack-sha256": s.Scanner.Signatures.RulepackSHA256, "rulepack": s.RulepackPath, "yara": s.ExtraRulesPath,
	}
	if s.Reviewer != nil {
		v := s.Reviewer.Provider
		values["llm-provider"] = v.Kind
		values["llm-endpoint"] = v.Endpoint
		values["llm-model"] = v.Model
		values["llm-aws-region"] = v.Region
		values["llm-aws-access-key-env"] = v.AccessEnv
		values["llm-aws-secret-key-env"] = v.SecretEnv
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
	if p.explicit["review"] == "false" {
		s.Reviewer = nil
	}

	values := inheritedValues(s)
	if s.Scanner.Checks != nil && (p.explicit["profile"] == "" || p.explicit["profile"] == "custom") {
		values["checks"] = (&checkSelection{value: *s.Scanner.Checks}).String()
	}
	// Presence tests (including explicit false) apply to the invocation only.
	maps.Copy(values, p.explicit)

	return p.rules.ValidateMerged(values, p.explicit, "--")
}
