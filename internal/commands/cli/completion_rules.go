package cli

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/commands/compat"
)

// Only registry literals enter seen. A filename resembling an option cannot
// activate a rule, and arbitrary user input never becomes shell syntax.
func (c catalog) markers(b *strings.Builder, fish bool) {
	c.groupedMarkers(b, fish)
	cases := c.markerCases()
	writeMarkers(b, fish, cases)
}

func (c catalog) markerCases() map[string][]string {
	cases := map[string][]string{}

	for cmd, r := range c {
		for _, o := range r {
			addMarkers(cases, o, "--"+o.name, "")

			if o.short != "" {
				addMarkers(cases, o, o.short, "")
			}
		}

		for _, rule := range r.rules(cmd) {
			for _, term := range slices.Concat(rule.When, rule.Options) {
				key, want, _ := compat.Split(term)
				opt := r[key]
				addMarkers(cases, opt, "--"+key, want)

				if opt.short != "" {
					addMarkers(cases, opt, opt.short, want)
				}
			}
		}
	}

	return cases
}

func writeMarkers(b *strings.Builder, fish bool, cases map[string][]string) {
	for _, key := range slices.Sorted(maps.Keys(cases)) {
		name, value, _ := compat.Split(key)
		if name == flagChecks {
			for _, check := range compat.RequiredChecks(value) {
				if fish {
					fmt.Fprintf(b, `    switch "$token"
    case '--checks=*%s*'
    case '--checks=*'
      set seen "$seen"'%s|'
    end
`, check, key)
				} else {
					fmt.Fprintf(b, `    case $token in --checks=*%s*) ;; --checks=*) seen="${seen}%s|";; esac
`, check, key)
				}
			}
		}

		if value != compat.Multiple {
			continue
		}

		if fish {
			fmt.Fprintf(b, `    if string match -q -- '--%[1]s=*' "$token"; and string match -q '*|@%[1]s|*' -- "$seen"
      set seen "$seen"'%[2]s|'
    end
`, name, key)
		} else {
			fmt.Fprintf(b, `    if [[ $token == --%[1]s=* && $seen == *'|@%[1]s|'* ]]; then seen="${seen}%[2]s|"; fi
`, name, key)
		}
	}

	writeMarkerCases(b, fish, cases)
}

func writeMarkerCases(b *strings.Builder, fish bool, cases map[string][]string) {
	for _, presence := range []bool{true, false} {
		if fish {
			b.WriteString("    switch \"$token\"\n")
		} else {
			b.WriteString("    case $token in\n")
		}

		for _, key := range slices.Sorted(maps.Keys(cases)) {
			if len(cases[key]) == 0 || strings.HasPrefix(key, "@") != presence {
				continue
			}

			v := cases[key]
			slices.Sort(v)

			v = slices.Compact(v)

			if name, present := strings.CutPrefix(key, "@"); present {
				key += "|--" + name
				if short := shortFlagName(name); short != "" {
					key += "|" + short
				}
			}

			if fish {
				fmt.Fprintf(b, "    case '%s'\n      set seen \"$seen\"'%s|'\n", strings.Join(v, "' '"), key)
			} else {
				fmt.Fprintf(b, "      %s) seen=\"${seen}%s|\";;\n", strings.Join(v, "|"), key)
			}
		}

		if fish {
			b.WriteString("    end\n")
		} else {
			b.WriteString("    esac\n")
		}
	}
}

func (r flagRegistry) exclusions(cmd string) map[string][]string {
	result := map[string][]string{}
	rules := r.rules(cmd)
	imply := rules.Implications()
	block := func(when, targets []string) { r.block(result, imply(when), imply(targets)) }

	for _, rule := range rules {
		if rule.Conflict {
			block(rule.When, rule.Options)
			block(rule.Options, rule.When)
		} else if len(rule.Options) == 1 {
			k, v, _ := compat.Split(rule.Options[0])
			if v == "" {
				continue
			}

			choices := r[k].choices
			if r[k].boolean {
				choices = []string{"true", "false"}
			}

			for _, other := range choices {
				if other != v {
					opposite := []string{k + "=" + other}
					block(rule.When, opposite)
					block(opposite, rule.When)
				}
			}
		}
	}

	return result
}

func (c catalog) filterChoices(b *strings.Builder, shell string) {
	fish := shell == "fish"
	if fish {
		b.WriteString("  switch \"$route\"\n")
	} else {
		b.WriteString("  case $route in\n")
	}

	for _, cmd := range slices.Sorted(maps.Keys(c)) {
		filters, repeated := c.commandFilters(cmd)
		if len(filters) == 0 && len(repeated) == 0 {
			continue
		}

		if fish {
			fmt.Fprintf(b, "    case '%s'\n", cmd)
		} else {
			fmt.Fprintf(b, "    '%s')\n", cmd)
		}

		if len(repeated) > 0 {
			if fish {
				fmt.Fprintf(b, "      set repeatable %s\n", strings.Join(repeated, " "))
			} else {
				fmt.Fprintf(b, "      repeatable=' %s '\n", strings.Join(repeated, " "))
			}
		}

		for _, term := range slices.Sorted(maps.Keys(filters)) {
			v := filters[term]
			slices.Sort(v)

			blocked := strings.Join(slices.Compact(v), " ")
			if fish {
				fmt.Fprintf(b, "      string match -q '*|%s|*' -- \"$seen\"; and set -a blocked %s\n", term, blocked)
			} else {
				fmt.Fprintf(b, "      if [[ $seen == *'|%s|'* ]]; then blocked=\"$blocked %s \"; fi\n", term, blocked)
			}
		}

		if !fish {
			b.WriteString("      ;;\n")
		}
	}

	if fish {
		b.WriteString(`  end
  for word in (string split ' ' -- $choices)
    set -l key $word
    if test -n "$prev"
      set key "$prev=$word"
    end
    if test -z "$prev"; and not contains -- "$word" $repeatable; and string match -q "*|$word|*" -- "$seen"
      continue
    end
    if string match -q -- '--*' "$key"
      set -l marker (string replace -- '--' '@' "$key")
      if contains -- "$marker" $blocked; and string match -q "*|$marker|*" -- "$seen"
        continue
      end
    end
    contains -- "$key" $blocked; or printf '%s\n' "$word"
  end
`)
	} else {
		b.WriteString(`  esac
  local word filtered=''
  for word in `)

		if shell == "zsh" {
			b.WriteString("${=choices}")
		} else {
			b.WriteString("$choices")
		}

		b.WriteString(`; do
    if [[ -z $prev && $repeatable != *" $word "* && $seen == *"|$word|"* ]]; then continue; fi
    if [[ $word == --* && $blocked == *" @${word#--} "* && $seen == *"|@${word#--}|"* ]]; then continue; fi
    if [[ $blocked != *" ${prev:+$prev=}$word "* ]]; then filtered="$filtered $word"; fi
  done
  choices=$filtered
`)
	}
}

func addMarkers(cases map[string][]string, o option, alias, want string) {
	key := o.name
	if alias == o.short && o.shortValue != "" {
		switch want {
		case "":
			cases["@"+key] = append(cases["@"+key], alias)
		case o.shortValue:
			cases[key+"="+want] = append(cases[key+"="+want], alias)
		}

		return
	}

	if want == "" {
		cases["@"+key] = append(cases["@"+key], alias+"=*")
		if o.boolean {
			cases["@"+key] = append(cases["@"+key], alias)
		}

		return
	}

	if key == flagChecks || want == compat.Multiple {
		cases[key+"="+want] = nil
		return
	}

	if !o.boolean {
		for _, v := range o.choices {
			cases[key+"="+v] = append(cases[key+"="+v], alias+"="+v)
		}

		return
	}

	cases[key+"=true"] = append(cases[key+"=true"], alias)

	for _, v := range []string{"true", "True", "TRUE", "1", "t", "T", "false", "False", "FALSE", "0", "f", "F"} {
		enabled, _ := strconv.ParseBool(v)
		term := key + "=" + strconv.FormatBool(enabled)
		cases[term] = append(cases[term], alias+"="+v)
	}
}

func (r flagRegistry) block(result map[string][]string, when, targets []string) {
	for _, trigger := range when {
		k, v, _ := compat.Split(trigger)
		if v == "" {
			trigger = "@" + k
		}

		for _, target := range targets {
			name, want, _ := compat.Split(target)

			opt := r[name]
			if name == flagChecks && want != "" {
				for _, check := range checkSuggestions() {
					if compat.CheckSelectionMatches(check, want) {
						result[trigger] = append(result[trigger], "--"+name+"="+check)
					}
				}
			} else if want == compat.Multiple {
				result[trigger] = append(result[trigger], "@"+name)
			} else if want != "" && !opt.boolean {
				result[trigger] = append(result[trigger], "--"+name+"="+want)
				if opt.short != "" {
					result[trigger] = append(result[trigger], opt.short+"="+want)
				}
			} else if want != "false" {
				result[trigger] = append(result[trigger], "--"+name)
				if opt.short != "" {
					result[trigger] = append(result[trigger], opt.short)
				}
			}
		}
	}
}

func (c catalog) commandFilters(cmd string) (map[string][]string, []string) {
	r := c[cmd]

	filters := r.exclusions(cmd)
	if repo, ok := c[cmd+" --repo"]; ok {
		for k := range r {
			if other, shared := repo[k]; shared {
				for _, v := range r[k].choices {
					if !slices.Contains(other.choices, v) {
						filters[k+"="+v] = append(filters[k+"="+v], "--repo", shortFlagName(flagRepo))
					}
				}
			} else {
				filters["@"+k] = append(filters["@"+k], "--repo", shortFlagName(flagRepo))
			}
		}
	}

	var repeated []string

	for _, o := range r {
		if o.repeat {
			repeated = append(repeated, "--"+o.name)
			if o.short != "" {
				repeated = append(repeated, o.short)
			}
		}
	}

	slices.Sort(repeated)

	return filters, repeated
}

// Grouped switches carry the same markers as individual short options.
func (c catalog) groupedMarkers(b *strings.Builder, fish bool) {
	aliases := map[string]option{}

	for _, r := range c {
		for _, o := range r {
			if o.short != "" && (o.boolean || o.shortValue != "") {
				aliases[o.short] = o
			}
		}
	}

	if fish {
		b.WriteString("    if string match -qr '^-[a-zA-Z]{2,}$' -- \"$token\"\n")
	} else {
		b.WriteString("    if [[ $token == -[a-zA-Z][a-zA-Z]* && $token != *=* ]]; then\n")
	}

	for _, short := range slices.Sorted(maps.Keys(aliases)) {
		o := aliases[short]

		value := o.shortValue
		if o.boolean {
			value = "true"
		}

		marker := "@" + o.name + "|--" + o.name + "|" + short + "|" + o.name + "=" + value + "|"
		if fish {
			fmt.Fprintf(b, "      string match -q '*%s*' -- \"$token\"; and set seen \"$seen\"'%s'\n", short[1:], marker)
		} else {
			fmt.Fprintf(b, "      if [[ $token == *%s* ]]; then seen=\"\x24{seen}%s\"; fi\n", short[1:], marker)
		}
	}

	if fish {
		b.WriteString("    end\n")
	} else {
		b.WriteString("    fi\n")
	}
}
