package cli

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/commands/compat"
)

// A registrySink stops command setup at parseFlags, before reading any inputs.
type registrySink struct {
	io.Writer
	options flagRegistry
}
type catalog map[string]flagRegistry

func commands(ctx context.Context) catalog {
	c := catalog{}

	for _, spec := range routes() {
		switch spec.kind {
		case noFlags:
			c[spec.name] = flagRegistry{}
		case inspectionFlags:
			_, fs := requestFlagSet(spec.name, io.Discard, nil)
			c[spec.name] = registryFor(fs)
		case standardFlags:
			sink := &registrySink{Writer: io.Discard}
			spec.run(ctx, []string{"--help"}, io.Discard, sink)
			c[spec.name] = sink.options
		}
	}

	return c
}

func fullHelp(out io.Writer) int {
	var b strings.Builder
	b.WriteString(usage())

	c := commands(context.Background())
	for _, name := range slices.Sorted(maps.Keys(c)) {
		if len(c[name]) > 0 {
			c[name].help(name, flagHelpAll, &b)
		}
	}

	return writeText(out, b.String())
}

func topicHelp(ctx context.Context, args []string, out, diag io.Writer) int {
	selected, matched := matchCommand(args)
	if matched == 0 || len(args) > matched+1 {
		return usageError(diag, "unknown command or topic")
	}

	if selected.kind == noFlags {
		if matched != len(args) {
			return usageError(diag, "unknown topic "+args[matched])
		}

		return writeText(out, selected.synopsis())
	}

	cmd := selected.name

	topic := flagHelpAll
	if matched < len(args) {
		topic = args[matched]
	}

	c := commands(ctx)
	if cmd == "scan" || cmd == "compare" {
		if topic == shortFlagName(flagFiles) || topic == "repository" || strings.HasPrefix(topic, "--") && c[cmd][topic[2:]].name == "" {
			cmd += " --repo"
		}
	}

	if topic == "repository" {
		if !isRepositoryCommand(cmd) {
			return usageError(diag, "unknown topic "+topic)
		}

		topic = flagHelpAll
	}

	return c[cmd].help(cmd, topic, out)
}

func (r flagRegistry) help(cmd, topic string, w io.Writer) int {
	var b strings.Builder
	fmt.Fprintf(&b, "\nUsage of %s:\n", cmd)

	base := strings.TrimSuffix(cmd, " --repo")
	if topic == "examples" && (base == "scan" || base == "compare") {
		return writeText(w, "scout scan -RA -f json -o ../report.json .\nscout compare -R --changes activation base candidate\n")
	}

	shown := map[string]bool{}

	for _, key := range slices.Sorted(maps.Keys(r)) {
		o := r[key]
		if !helpMatch(topic, key) && topic != "--"+key && topic != o.short {
			continue
		}

		shown[key] = true

		label := "--" + key
		if o.short != "" {
			label += ", " + o.short
		}

		if o.shortValue != "" {
			label += " (=" + o.shortValue + ")"
		}

		if len(o.choices) > 0 {
			label += " " + strings.Join(o.choices, "|")
		} else if !o.boolean {
			label += " " + strings.ToUpper(o.kind)
		}

		initial := o.initial
		if initial == "" {
			initial = "unset"
		}

		fmt.Fprintf(&b, "  %s\n      %s (default: %s)\n", label, o.usage, initial)
	}

	if len(r) > 0 && len(shown) == 0 {
		return writeTextError(w, "unknown topic "+topic)
	}

	for _, rule := range r.rules(cmd) {
		for _, term := range slices.Concat(rule.When, rule.Options) {
			key, _, _ := compat.Split(term)
			if shown[key] {
				fmt.Fprintf(&b, "  * %s\n", rule.Text("--"))
				break
			}
		}
	}

	if topic == flagHelp {
		b.WriteString("Use --help-all or scout help " + base + " limits|output|security|repository|extraction|examples\n")
	}

	return writeText(w, b.String())
}
