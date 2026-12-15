package scout

import (
	"github.com/skarm/scout/internal/analysis/analyzer"
	"github.com/skarm/scout/internal/analysis/engine"
	"github.com/skarm/scout/knowledge"
	"github.com/skarm/scout/report"
)

// Rule describes a trusted scanner check, including its coverage limitations.
type Rule = report.Rule

// Rules returns a detached catalog without capturing input or contacting services.
// With all=true it also includes opt-in checks, even when their backend is not
// linked. InspectionPlan describes availability and selection for a given scan.
func Rules(all bool) []Rule {
	catalog := analyzer.NewCatalog(analyzer.Selection{Patterns: all, Python: all})

	rules := catalog.Rules()
	for i := range rules {
		rules[i] = knowledge.WithGuidance(rules[i])
	}

	return appendOptionalRules(rules, all, all)
}

// Discovery and engine identity have different base orders, but append
// optional descriptors in the same order.
func appendOptionalRules(rules []report.Rule, yara, advisories bool) []report.Rule {
	if yara {
		rules = append(rules, engine.SignatureRules()...)
	}

	if advisories {
		rules = append(rules, engine.AdvisoryRules()...)
	}

	return rules
}
