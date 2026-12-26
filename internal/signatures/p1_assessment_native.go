//go:build !coreonly && cgo

package signatures

import (
	"slices"
	"strings"

	"github.com/skarm/scout/report"

	yrx "github.com/VirusTotal/yara-x/go"
)

func (s nativeSource) assessP1Rule(rule string, patterns []yrx.Pattern) (report.Severity, bool, bool, error) {
	required, limited := s.p1RequiredPatterns(rule, patterns)
	if len(required) > 0 {
		return report.High, true, false, nil
	}

	severity := p1BaseSeverity(rule)
	eligible, count := false, 0

	for _, pattern := range patterns {
		if rule == multilineShellRule && !strings.HasPrefix(pattern.Identifier(), "$attack_") {
			continue
		}

		for _, hit := range pattern.Matches() {
			count++
			if count > maxNativeAssessedMatches {
				return severity, eligible, true, nil
			}

			span, err := s.span(hit)
			if err != nil {
				return "", false, false, err
			}

			if !s.acceptsInstance(rule, pattern.Identifier(), span) {
				continue
			}

			eligible = true

			if strongAssessmentPattern(rule, pattern.Identifier()) {
				return report.High, true, false, nil
			}

			if strings.HasPrefix(pattern.Identifier(), "$use_") || rule == ransomwareRule && pattern.Identifier() == "$ext_rename" {
				severity = report.Medium
			}

			break
		}
	}

	return severity, eligible, limited, nil
}

// Complete structural combinations stay visible across padding and declaration
// reordering. Proximity only improves the witness; it never exempts a full chain.
func (s nativeSource) p1RequiredPatterns(rule string, patterns []yrx.Pattern) ([]string, bool) {
	var groups [][]string

	switch rule {
	case multilineShellRule:
		groups = [][]string{
			{pythonSocketPattern, "$py_redir", "$py_shell"},
			{pythonSocketPattern, "$py_redir", pythonShellAliasPattern},
			{pythonSocketPattern, pythonSocketStreamPattern, "$py_shell"},
			{pythonSocketPattern, pythonSocketStreamPattern, pythonShellAliasPattern},
			{"$pl_sock", "$pl_redir", "$pl_shell"},
		}
	case c2FrameworkRule:
		groups = [][]string{{"$config_type", "$config_server", "$config_public", "$config_watermark"}}
	default:
		return nil, false
	}

	limited := false

	for _, group := range groups {
		possible, unresolved := 0, false

		for _, name := range group {
			for _, pattern := range patterns {
				if pattern.Identifier() != name {
					continue
				}

				if _, ok, exhausted := s.p1PatternWitness(pattern); ok || exhausted {
					possible++
					unresolved = unresolved || exhausted

					break
				}
			}
		}

		// A missing member rules out this alternative without further work.
		if possible == len(group) {
			if !unresolved {
				return group, false
			}

			limited = true
		}
	}

	return nil, limited
}

func (s nativeSource) seedP1Evidence(rule string, patterns []yrx.Pattern, collector *nativeSpanCollector) error {
	if rule == webhookRule {
		// Reserve one witness per required role before repeated sources fill the budget.
		seen := make(map[string]bool)

		for _, pattern := range patterns {
			role := patternRole(rule, pattern.Identifier())
			if role == "" || seen[role] || len(pattern.Matches()) == 0 {
				continue
			}

			if _, err := collector.add(s, rule, pattern.Identifier(), pattern.Matches()[0]); err != nil {
				return err
			}

			seen[role] = true
		}

		return nil
	}

	names, _ := s.p1RequiredPatterns(rule, patterns)
	names = append(names, ciscoRequiredPatterns(rule, patterns)...)

	for _, name := range names {
		for _, pattern := range patterns {
			if pattern.Identifier() != name {
				continue
			}

			index, ok, _ := s.p1PatternWitness(pattern)
			if !ok {
				continue
			}

			_, err := collector.add(s, rule, name, pattern.Matches()[index])
			if err != nil {
				return err
			}
		}
	}

	return nil
}

func (s nativeSource) p1PatternWitness(pattern yrx.Pattern) (index int, found, limited bool) {
	hits := pattern.Matches()
	if pattern.Identifier() != pythonSocketStreamPattern && pattern.Identifier() != pythonShellAliasPattern {
		return 0, len(hits) > 0, false
	}

	for i, hit := range hits {
		if i >= maxNativeAssessedMatches {
			return 0, false, true
		}

		span, err := s.span(hit)
		if err == nil && s.acceptsInstance(multilineShellRule, pattern.Identifier(), span) {
			return i, true, false
		}
	}

	return 0, false, false
}

func ciscoRequiredPatterns(rule string, patterns []yrx.Pattern) []string {
	var groups [][]string

	switch rule {
	case "Scout_Cisco_CredentialRead_NetworkWrite":
		groups = [][]string{{"$read_py", "$read_js", "$read_go", "$read_sh"}, {"$write"}, {"$destination"}}
	case "Scout_Cisco_RemoteMiner_AcquireExec":
		groups = [][]string{{"$acquire"}, {"$execute"}, {"$remote"}}
	case "Scout_Cisco_Cron_C2_Persistence":
		groups = [][]string{{"$endpoint"}, {"$schedule"}, {"$execute"}}
	case "Scout_Cisco_EncodedArchive_StageExec":
		alternatives := [][]string{
			{"$py_decode", "$py_archive", "$py_extract", "$py_exec"},
			{"$sh_decode", "$sh_archive", "$sh_exec"},
		}
		for _, names := range alternatives {
			missing := slices.ContainsFunc(names, func(name string) bool { return !nativePatternPresent(patterns, name) })
			if !missing {
				return names
			}
		}

		return nil
	default:
		return nil
	}

	var out []string

	for _, choices := range groups {
		for _, name := range choices {
			if nativePatternPresent(patterns, name) {
				out = append(out, name)
				break
			}
		}
	}

	return out
}

func nativePatternPresent(patterns []yrx.Pattern, name string) bool {
	for _, p := range patterns {
		if p.Identifier() == name && len(p.Matches()) > 0 {
			return true
		}
	}

	return false
}
