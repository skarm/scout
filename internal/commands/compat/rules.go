// Package compat describes dependencies shared by the CLI and config decoder.
package compat

import (
	"errors"
	"strings"
)

// Rule describes a conditional requirement or conflict. A term is a nonempty value, an explicit key (?key, even false), or key=value.
// Alternatives on either side are disjunctions. An empty trigger is unconditional.
type Rule struct {
	When, Options []string
	Conflict      bool
	Hint          string
	Summary       string
}
type Rules []Rule

func (rs *Rules) Credentials(provider, aws, key string) {
	bedrock := provider + "=bedrock"
	rs.Require(aws, bedrock)
	rs.Exclude(bedrock, "?"+key)
}

// ReviewRules apply after configuration overrides and before credential lookup.
func ReviewRules() Rules {
	var rs Rules
	rs.Require("profile=review", "review=true")
	rs.Require("review=true", "allow-source-upload=true")
	rs[len(rs)-1].Hint = "explicit source-upload grant"

	return rs
}

const Multiple = "multiple"

func (rs *Rules) SingleEnvironment(when string) {
	rs.Require(when, "agent")
	(*rs)[len(*rs)-1].Hint = "select one --agent"
	rs.Exclude(when, "agent=all project="+Multiple)
	(*rs)[len(*rs)-1].Hint = "select one --agent and at most one --project"
}

const StaticChecks = "python,yaml,toml,yara,patterns"

func (rs *Rules) Require(when, alternatives string) {
	*rs = append(*rs, Rule{When: strings.Fields(when), Options: strings.Fields(alternatives)})
}

func (rs *Rules) All(when, names string) {
	for name := range strings.FieldsSeq(names) {
		rs.Require(when, name)
	}
}

func (rs *Rules) Exclude(when, names string) {
	*rs = append(*rs, Rule{When: strings.Fields(when), Options: strings.Fields(names), Conflict: true})
}

func Split(term string) (key, value string, present bool) {
	key, value, _ = strings.Cut(term, "=")
	key, present = strings.CutPrefix(key, "?")

	return
}

func matches(terms []string, values, explicit map[string]string) bool {
	for _, term := range terms {
		key, want, present := Split(term)

		got, ok := values[key]
		if present {
			if _, exists := explicit[key]; exists {
				return true
			}

			continue
		}

		if key == "checks" && ok && want != "" {
			if CheckSelectionMatches(got, want) {
				return true
			}

			continue
		}

		if ok && (want == "" && got != "" || want != "" && got == want) {
			return true
		}
	}

	return false
}

// RequiredChecks lists the checks whose omission activates a selection predicate.
func RequiredChecks(predicate string) []string {
	if predicate == "subset" {
		return strings.Split(StaticChecks, ",")
	}

	if name, ok := strings.CutPrefix(predicate, "without-"); ok {
		return []string{name}
	}

	return nil
}

func CheckSelectionMatches(selection, predicate string) bool {
	for _, name := range RequiredChecks(predicate) {
		if !strings.Contains(","+selection+",", ","+name+",") {
			return true
		}
	}

	return false
}

func (r Rule) Text(prefix string) string {
	if r.Summary != "" {
		return r.Summary
	}

	labels := func(terms []string) string {
		names := make([]string, len(terms))
		for i, t := range terms {
			if key, value, _ := Split(t); value == Multiple {
				names[i] = "multiple " + prefix + key + " values"
				continue
			}

			if check, ok := strings.CutPrefix(t, "checks=without-"); ok {
				names[i] = prefix + "checks without " + check
				continue
			}

			if t == "checks=subset" {
				names[i] = "a subset of " + prefix + "checks"
				continue
			}

			names[i] = prefix + strings.TrimSuffix(strings.TrimPrefix(t, "?"), "=true")
		}

		return strings.Join(names, " or ")
	}

	if len(r.When) == 0 {
		if r.Conflict {
			return "not allowed: " + labels(r.Options) + " (" + r.Hint + ")"
		}

		return "required: " + labels(r.Options)
	}

	when := r.When
	if !r.Conflict && len(r.Options) == 1 {
		name, want, _ := Split(r.Options[0])
		when = nil

		for _, trigger := range r.When {
			if trigger != name && trigger != "?"+name {
				when = append(when, trigger)
			}
		}

		if len(when) == 0 {
			if want == "true" {
				return prefix + name + " must be true when supplied"
			}

			return prefix + name + " requires a nonempty value"
		}
	}

	verb := " requires "
	if r.Conflict {
		verb = " conflicts with "
	}

	text := labels(when) + verb + labels(r.Options)
	if r.Hint != "" {
		text += " (" + r.Hint + ")"
	}

	return text
}

func (rs Rules) Validate(values map[string]string, prefix string) error {
	return rs.ValidateMerged(values, values, prefix)
}

func (rs Rules) ValidateMerged(values, explicit map[string]string, prefix string) error {
	for _, r := range rs {
		if (len(r.When) == 0 || matches(r.When, values, explicit)) && matches(r.Options, values, explicit) == r.Conflict {
			return errors.New(r.Text(prefix))
		}
	}

	return nil
}

type Object = map[string]any

// Schema emits JSON Schema constraints. Inherited keys can be supplied by an external config file only when the
// invocation has no explicit override. Grants are never inherited.
func (rs Rules) Schema(inherited map[string]bool) []Object {
	all := make([]Object, 0, len(rs))

	for _, r := range rs {
		test := alternatives(r.Options, nil)
		if r.Conflict {
			test = Object{"not": test}
		} else if inherited != nil {
			test = alternatives(r.Options, inherited)
		}

		if len(r.When) > 0 {
			test = Object{"if": alternatives(r.When, nil), "then": test}
		}

		all = append(all, test)
	}

	return all
}

func alternatives(terms []string, inherited map[string]bool) Object {
	var anyOf []Object

	for _, term := range terms {
		key, value, present := Split(term)
		cond := Object{"required": []string{key}}

		if !present {
			match := Object{"minLength": 1}

			if value == Multiple {
				match = Object{"minItems": 2}
			} else if key == "checks" && value != "" {
				names := RequiredChecks(value)

				full := make([]Object, 0, len(names))
				for _, name := range names {
					full = append(full, Object{"pattern": "(^|,)\\s*" + name + "\\s*(,|$)"})
				}

				match = Object{"not": Object{"allOf": full}}
			} else if value != "" {
				var v any = value
				if value == "true" || value == "false" {
					v = value == "true"
				}

				match = Object{"const": v}
			}

			cond["properties"] = Object{key: match}
		}

		anyOf = append(anyOf, cond)
		if inherited[key] {
			anyOf = append(anyOf, Object{"required": []string{"config"}, "not": Object{"required": []string{key}}})
		}
	}

	if len(anyOf) == 1 {
		return anyOf[0]
	}

	return Object{"anyOf": anyOf}
}

// Implications returns all triggers that necessarily imply a given condition.
// For partial command lines, an omitted prerequisite can still be supplied.
// A disjunction is never treated as requiring all its alternatives.
func (rs Rules) Implications() func([]string) []string {
	predecessors := map[string][]string{}

	for _, rule := range rs {
		if !rule.Conflict && len(rule.Options) == 1 {
			target := rule.Options[0]
			predecessors[target] = append(predecessors[target], rule.When...)
		}
	}

	return func(terms []string) []string {
		queue := append([]string(nil), terms...)
		seen := map[string]bool{}

		var out []string

		for len(queue) > 0 {
			term := queue[0]
			queue = queue[1:]

			if seen[term] {
				continue
			}

			seen[term] = true
			out = append(out, term)
			queue = append(queue, predecessors[term]...)
		}

		return out
	}
}
