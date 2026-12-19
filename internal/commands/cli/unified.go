package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	configfile "github.com/skarm/scout/internal/commands/config"
	"github.com/skarm/scout/internal/discovery"
	"github.com/skarm/scout/internal/distribution/integrations"
	"github.com/skarm/scout/knowledge"
)

func isSwitch(f *flag.Flag) bool {
	if f == nil {
		return false
	}

	b, ok := f.Value.(interface{ IsBoolFlag() bool })

	return ok && b.IsBoolFlag()
}

func bindChanges(fs *flag.FlagSet, v *bool) {
	fs.Func(flagChanges, "changes requiring review", func(s string) error {
		*v = s == configfile.SelectionActivation

		return nil
	})
}

func isRepositoryCommand(cmd string) bool {
	return cmd == "scan --repo" || cmd == "compare --repo" || cmd == "state approve"
}

// Read selectors only in option positions. Values and everything following
// the first operand or -- must stay opaque, including paths named -R.
func inspectInputs(ctx context.Context, cmd string, args []string, stdin io.Reader, out, diag io.Writer) int {
	patch, fs := requestFlagSet(cmd, diag, nil)
	tree, repoFS := requestFlagSet(cmd+" --repo", diag, nil)
	normal, repo := registryFor(fs), registryFor(repoFS)
	options := maps.Clone(repo)
	maps.Copy(options, normal)

	tokens, err := options.tokens(args)
	if err != nil {
		return usageError(diag, err.Error())
	}

	if hasRepo(tokens) {
		patch, fs, normal = tree, repoFS, repo
	}

	if err = applyTokens(fs, normal, tokens); err != nil {
		return requestError(err, diag)
	}

	patch.record(fs, normal)

	if fs == repoFS {
		return executeRepository(ctx, fs.Name(), *patch, out, diag)
	}

	r, err := patch.resolveOrdinary()
	if err != nil {
		return requestError(err, diag)
	}

	if cmd == "compare" {
		return compareCommand(ctx, r, out, diag)
	}

	return scanCommand(ctx, r, stdin, out, diag)
}

func hasRepo(flags []argument) bool {
	for _, f := range flags {
		if f.name == flagRepo {
			return true
		}
	}

	return false
}

type (
	argument     struct{ name, raw string }
	flagRegistry map[string]option
	option       struct {
		name, short, kind, usage, initial, shortValue string
		repeat, boolean, nonempty, positive           bool
		choices                                       []string
	}
)

func registryFor(fs *flag.FlagSet) flagRegistry {
	r := flagRegistry{}

	fs.VisitAll(func(f *flag.Flag) {
		_, description := flag.UnquoteUsage(f)

		o := option{name: f.Name, short: shortFlagName(f.Name), kind: "string", usage: description, initial: f.DefValue, boolean: isSwitch(f)}
		if g, ok := f.Value.(flag.Getter); ok {
			switch g.Get().(type) {
			case bool:
				o.kind = "boolean"
			case int, int64, uint, uint64:
				o.kind = "integer"
			}
		}

		_, o.repeat = f.Value.(*repeated)
		o.choices = configfile.Choices(strings.ReplaceAll(o.name, "-", "_"))

		switch f.Name {
		case flagFormat:
			switch o.initial {
			case "auto":
				if strings.HasPrefix(fs.Name(), "snapshot ") {
					o.choices = slices.DeleteFunc(o.choices, func(v string) bool { return v == string(prettyFormat) })
				}
			case "text":
				o.choices = []string{"text", "json", "yaml"}
			case "json":
				o.choices = []string{"json", "yaml"}
			}
		case flagProfile:
			if isRepositoryCommand(fs.Name()) {
				o.choices = slices.DeleteFunc(o.choices, func(v string) bool { return v == "review" })
			}
		case flagMode:
			o.choices = knowledge.Modes()
		case flagAgent:
			o.choices = discovery.AgentSelectors()
		case flagKind:
			o.choices = discovery.KindSelectors()
		case flagBundle:
			o.choices = integrations.Names()
		case flagLLMProvider:
			o.choices = configfile.Choices("provider")
		case flagTransport:
			o.choices = []string{mcpTransportStdio, mcpTransportHTTP}
		case flagPRProvider:
			o.choices = []string{"github", "gitlab"}
		case flagFiles:
			o.shortValue = configfile.SelectionActivation
		case flagChanges:
			o.initial = configfile.SelectionAll
		case flagScope:
			o.initial = "conservative"
		}

		o.constraints()
		r[f.Name] = o
	})

	r[flagHelp] = option{name: flagHelp, short: shortFlagName(flagHelp), kind: "boolean", boolean: true, usage: "Show command help"}

	if fs.Name() == "scan" || fs.Name() == "compare" || strings.HasSuffix(fs.Name(), " --repo") {
		if !isRepositoryCommand(fs.Name()) {
			r[flagRepo] = option{name: flagRepo, short: shortFlagName(flagRepo), kind: "boolean", boolean: true, usage: "Select a local worktree"}
		}

		r[flagHelpAll] = option{name: flagHelpAll, kind: "boolean", boolean: true, usage: "List every option for this mode"}
	}

	return r
}

func (r flagRegistry) short(s string) (option, bool) {
	for _, o := range r {
		if o.short == s {
			return o, true
		}
	}

	return option{}, false
}

func (r flagRegistry) tokens(args []string) ([]argument, error) {
	var list []argument

	seen := map[string]bool{}

	for len(args) > 0 {
		raw := args[0]
		if raw == "--" || raw == "-" || !strings.HasPrefix(raw, "-") {
			for _, path := range args {
				list = append(list, argument{raw: path})
			}

			break
		}

		args = args[1:]

		opts, value, has, err := r.expand(raw)
		if err != nil {
			return nil, err
		}

		for _, o := range opts {
			if seen[o.name] && !o.repeat {
				return nil, fmt.Errorf("duplicate option --%s", o.name)
			}

			seen[o.name] = true

			var token string

			token, args, err = optionToken(o, raw, value, has, args)
			if err != nil {
				return nil, err
			}

			list = append(list, argument{name: o.name, raw: token})
		}
	}

	return list, nil
}

func (r flagRegistry) expand(raw string) ([]option, string, bool, error) {
	key, value, has := strings.Cut(raw, "=")
	if strings.HasPrefix(key, "--") {
		o, ok := r[key[2:]]
		if !ok {
			return nil, "", false, fmt.Errorf("unknown option %s", key)
		}

		return []option{o}, value, has, nil
	}

	if key == "-" {
		return nil, "", false, fmt.Errorf("invalid short option %s", key)
	}

	var opts []option

	for _, ch := range key[1:] {
		o, ok := r.short("-" + string(ch))
		if !ok || len(key) > 2 && (!o.boolean && o.shortValue == "" || has) {
			return nil, "", false, fmt.Errorf("invalid short option %s", key)
		}

		opts = append(opts, o)
	}

	return opts, value, has, nil
}

func optionToken(o option, raw, value string, has bool, args []string) (string, []string, error) {
	switch {
	case o.shortValue != "" && !strings.HasPrefix(raw, "--"):
		if has {
			return "", nil, fmt.Errorf("%s takes no value", o.short)
		}

		value = o.shortValue
	case o.boolean:
		if has && (o.name == flagRepo || o.name == flagHelp || o.name == flagHelpAll) {
			return "", nil, fmt.Errorf("--%s takes no value", o.name)
		}

		if !has {
			value = "true"
		}
	case !has:
		if len(args) == 0 {
			return "", nil, fmt.Errorf("missing value for --%s", o.name)
		}

		value, args = args[0], args[1:]
	}

	if o.kind == "integer" && isSize(o.name) {
		var err error

		value, err = configfile.SizeNumber(value)
		if err != nil {
			return "", nil, err
		}
	}

	return "--" + o.name + "=" + value, args, nil
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	options := registryFor(fs)
	if err := parseOptions(fs, options, args); err != nil {
		return err
	}

	return options.rules(fs.Name()).Validate(explicitValues(fs), "--")
}

func parseOptions(fs *flag.FlagSet, options flagRegistry, args []string) error {
	if sink, ok := fs.Output().(*registrySink); ok {
		sink.options = options
		return flag.ErrHelp
	}

	tokens, err := options.tokens(args)
	if err != nil {
		return err
	}

	return applyTokens(fs, options, tokens)
}

func applyTokens(fs *flag.FlagSet, options flagRegistry, tokens []argument) error {
	normalized := make([]string, 0, len(tokens))
	for _, t := range tokens {
		if t.name == flagRepo {
			if !strings.HasSuffix(fs.Name(), " --repo") {
				return errors.New("repository mode is unavailable here")
			}

			continue
		}

		if t.name == flagHelp || t.name == flagHelpAll {
			topic := flagHelpAll
			if _, ok := options[flagHelpAll]; ok {
				topic = t.name
			}

			if options.help(fs.Name(), topic, fs.Output()) != 0 {
				return errors.New("cannot print help")
			}

			return flag.ErrHelp
		}

		if t.name != "" {
			o, ok := options[t.name]
			if !ok {
				return fmt.Errorf("unknown option --%s for %s", t.name, fs.Name())
			}

			_, value, _ := strings.Cut(t.raw, "=")
			if err := o.validate(value); err != nil {
				return err
			}
		}

		normalized = append(normalized, t.raw)
	}

	fs.Usage = func() {}

	return fs.Parse(normalized)
}

func (o *option) constraints() {
	switch o.name {
	case flagConfig, flagStdin, flagCandidate, flagApprovedSHA256, flagPRHead, flagPolicy,
		flagPackKey, flagPackPublisher, flagPackSHA256, flagStateKey, flagStateEnvelope, flagState, flagSaveCandidate, flagHistoryDir, flagPack, flagPackStore:
		o.nonempty = true
		o.usage += " (nonempty)"
	case flagPackVersion:
		o.positive = true
		o.initial = ""
	}
}

func (o option) validate(value string) error {
	if o.nonempty && value == "" {
		return fmt.Errorf("--%s requires a nonempty value", o.name)
	}

	if o.positive {
		n, err := strconv.ParseInt(value, 0, strconv.IntSize)
		if err != nil || n < 1 {
			return fmt.Errorf("--%s requires a positive integer", o.name)
		}
	}

	if len(o.choices) > 0 && !slices.Contains(o.choices, value) {
		return fmt.Errorf("--%s requires %s", o.name, strings.Join(o.choices, " or "))
	}

	return nil
}
