package cli

import (
	"context"
	"io"
	"os"
	"slices"
	"strings"
)

type (
	action  func(context.Context, []string, io.Writer, io.Writer) int
	command struct {
		name, syntax string
		run          action
		kind         commandKind
	}
)
type commandKind uint8

const (
	standardFlags commandKind = iota
	inspectionFlags
	noFlags
)

func local(run func([]string, io.Writer, io.Writer) int) action {
	return func(_ context.Context, args []string, out, diag io.Writer) int { return run(args, out, diag) }
}

// The same paths drive dispatch, usage, schemas, completion and help.
func routes() []command {
	var list []command

	add := func(name, syntax string, run action, kind commandKind) {
		list = append(list, command{name, syntax, run, kind})
	}
	group := func(root, verbs string, run action) {
		for _, verb := range strings.Fields(verbs) {
			add(root+" "+verb, "[flags]", func(ctx context.Context, args []string, out, diag io.Writer) int {
				return run(ctx, append([]string{verb}, args...), out, diag)
			}, standardFlags)
		}
	}

	for _, cmd := range []string{"scan", "compare"} {
		for _, repo := range []bool{false, true} {
			name, syntax := cmd, "[flags] <before> <after>"
			if cmd == "scan" {
				syntax = "[flags] <target>... | [flags] --stdin NAME"
			}

			if repo {
				name += " --repo"

				if cmd == "scan" {
					syntax = "[flags] <directory>"
				}
			}

			add(name, syntax, func(ctx context.Context, args []string, out, diag io.Writer) int {
				if repo {
					args = append([]string{"--repo"}, args...)
				}

				return inspectInputs(ctx, cmd, args, os.Stdin, out, diag)
			}, inspectionFlags)
		}
	}

	add("state inspect", "FILE", local(inspectRecord), noFlags)
	add("state approve", "[flags] <directory>", approveCommand, inspectionFlags)
	add("state history", "[flags]", repositoryHistory, standardFlags)
	add("pack create", "[flags]", createRulepack, standardFlags)
	group("pack", "import", repositoryPackCommand)
	add("pack inspect", "[flags] FILE | --pack-store FILE [flags]", inspectPolicy, standardFlags)
	add("pack inspect --type rules", "[flags] FILE", inspectRulepack, standardFlags)
	group("pack", "activate rollback update audit", managePack)
	add("pack trial", "[flags]", trialPack, standardFlags)
	group("config", "show validate", configCommand)
	add("config init", "", initConfig, noFlags)
	add("classify", "[flags] SKILL.md", classifyCommand, standardFlags)
	group("snapshot", "create compare inspect", environmentSnapshotCommand)
	add("discover", "[flags] [--scan | --snapshot FILE] [-- <scan flags>]", discoverCommand, standardFlags)
	add("rules list", "[flags]", local(rulesCommand), standardFlags)
	add("profiles", "[flags]", local(profilesCommand), standardFlags)
	add("capabilities", "[flags]", local(capabilityCommand), standardFlags)
	add("doctor", "[flags]", selftest, standardFlags)
	group("baseline", "create approve renew", baselineCommand)
	add("policy shadow", "[flags]", policyCommand, standardFlags)
	add("mcp", "[flags]", func(ctx context.Context, args []string, out, diag io.Writer) int {
		return serveMCP(ctx, args, os.Stdin, out, diag)
	}, standardFlags)
	add("mcp snapshot", "[flags] <capture.json>", mcpSnapshotCommand, standardFlags)
	add("knowledge", "[flags]", local(knowledgeCommand), standardFlags)
	add("integrations list", "[flags]", local(integrationList), standardFlags)
	add("integrations export", "[flags]", integrationExport, standardFlags)
	add("registry fetch", "[flags]", fetchRegistry, standardFlags)
	add("registry compare", "[flags]", compareRegistry, standardFlags)
	add("attestation verify", "[flags]", attestationCommand, standardFlags)

	for _, name := range []string{"generate docs", "generate schema", "generate config-schema", "completion bash", "completion zsh", "completion fish"} {
		add(name, "", func(ctx context.Context, _ []string, out, diag io.Writer) int {
			return generateCLI(ctx, name, out, diag)
		}, noFlags)
	}

	add("help", "[command [topic]]", helpCommand, noFlags)
	add("version", "", versionCommand, noFlags)

	return list
}

func (c command) synopsis() string {
	return "scout " + strings.TrimSpace(c.name+" "+c.syntax) + "\n"
}

func usage() string {
	var b strings.Builder
	b.WriteString("Usage:\n")

	for _, cmd := range routes() {
		b.WriteString("  " + cmd.synopsis())
	}

	b.WriteString(usageNotes)

	return b.String()
}

func matchCommand(args []string) (command, int) {
	var selected command

	matched := 0

	for _, item := range routes() {
		path := strings.Fields(item.name)
		if len(path) > matched && len(args) >= len(path) && slices.Equal(args[:len(path)], path) {
			selected = item
			matched = len(path)
		}
	}

	return selected, matched
}

func dispatch(ctx context.Context, args []string, out, diag io.Writer) int {
	switch args[0] {
	case "-h", "--help":
		return helpCommand(ctx, args[1:], out, diag)
	case "-v", "--version":
		return versionCommand(ctx, args[1:], out, diag)
	}

	selected, matched := matchCommand(args)
	if matched == 0 {
		if len(args) == 2 && isHelp(args[1]) {
			return groupHelp(args[0], out, diag)
		}

		return usageError(diag, "unknown command")
	}

	tail := args[matched:]
	if selected.kind == noFlags && selected.name != "help" && len(tail) > 0 {
		if len(tail) == 1 && isHelp(tail[0]) {
			return writeText(out, selected.synopsis())
		}

		if selected.syntax == "" {
			return usageError(diag, "unexpected argument")
		}
	}

	return selected.run(ctx, tail, out, diag)
}
func isHelp(s string) bool { return s == "-h" || s == "--help" }
func groupHelp(name string, out, diag io.Writer) int {
	var b strings.Builder

	for _, cmd := range routes() {
		if strings.HasPrefix(cmd.name, name+" ") {
			b.WriteString(cmd.synopsis())
		}
	}

	if b.Len() == 0 {
		return usageError(diag, "unknown command")
	}

	return writeText(out, b.String())
}

func inspectPolicy(ctx context.Context, args []string, out, diag io.Writer) int {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		args = append(append([]string{}, args[1:]...), "--", args[0])
	}

	return repositoryPackCommand(ctx, append([]string{"inspect"}, args...), out, diag)
}
