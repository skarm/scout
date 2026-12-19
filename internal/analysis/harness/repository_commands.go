package harness

import (
	"path"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/hooktrace"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

func (f *repoFile) command(i int, base, text string, args *jsonconfig.Node) {
	if i < 0 || base == "" {
		return
	}

	text = f.expandBase(i, base, text)

	words := []string{text}
	if args == nil {
		tree, err := shellsyntax.Parse(f.ctx, text)

		cmd, ok := hooktrace.SimpleShellCommand(tree)
		if err != nil || !ok {
			f.gap(i, "unsupported_shell")
			return
		}

		words = nil

		for _, word := range cmd.Words {
			v, known := hooktrace.SymbolicWord(word, f.host, true)
			if !known {
				f.gap(i, "dynamic_argument")
				return
			}

			words = append(words, v)
		}
	} else {
		if args.Kind != jsonconfig.KindArray {
			f.gap(i, "invalid_arguments")
			return
		}

		for _, a := range args.Elements {
			v, ok := a.Text()
			if !ok {
				f.gap(i, "dynamic_argument")
				return
			}

			words = append(words, f.expandBase(i, base, v))
		}
	}

	f.argv(i, base, words)
}

func (f *repoFile) argv(i int, base string, words []string) {
	if i < 0 {
		return
	}

	if len(words) == 0 || words[0] == "" {
		f.gap(i, "empty_command")
		return
	}

	candidate, runtime, reason := commandOperand(words)
	if reason != "" {
		f.gap(i, reason)
		return
	}

	if strings.ContainsAny(candidate, "$`{}") {
		f.gap(i, "dynamic_argument")
		return
	}

	local := runtime || strings.ContainsAny(candidate, "/\\") || path.Ext(candidate) != ""

	f.report.Entries[i].External = runtime || !local
	if local {
		role, basis := "implementation", "literal_project_path"
		if f.report.Entries[i].Event == "model_request" {
			role, basis = "model_instruction", "explicit_request"
		}

		f.local(i, base, candidate, role, basis)
	}

	for _, v := range words[1:] {
		if v == candidate {
			continue
		}

		if strings.HasPrefix(v, "-") {
			_, v, _ = strings.Cut(v, "=")
		}

		if dataArgument(v) {
			f.local(i, base, v, "data", "file_argument")
		}
	}
}

func dataArgument(value string) bool {
	if strings.Contains(value, "://") {
		return false
	}

	if strings.Contains(value, "/") {
		return true
	}
	// A dotted number alone (version, address) is weak evidence of a file.
	return path.Ext(value) != "" && strings.Trim(value, "0123456789.") != ""
}

func (f *repoFile) instruction(d document.File, root *jsonconfig.Node) {
	text := f.file.Content()

	start, ok := document.MarkdownBodyStart(f.ctx, text)
	if !ok || start > 3 && root == nil {
		f.invalid("invalid_frontmatter")
		return
	}

	condition := "potential_context"

	if always := root.Get("alwaysApply"); always != nil {
		if always.Kind != jsonconfig.KindBool {
			f.invalid("invalid_condition")
			return
		}

		if always.Bool {
			condition = "always_context"
		} else {
			condition = "conditional_context"
		}
	}

	if path.Base(f.name) == ".cursorrules" {
		condition = "legacy_context"
	}

	for _, key := range []string{"globs", "applyTo", "paths"} {
		if n := root.Get(key); n != nil {
			if !repoPatterns(n) {
				f.invalid("invalid_condition")
				return
			}

			condition = "path_condition"
		}
	}

	if strings.HasSuffix(f.name, ".instructions.md") && root.Get("applyTo") == nil {
		f.invalid("missing_apply_to")
		return
	}

	if permissions := root.Get("allowed-tools"); permissions != nil {
		f.entry(permissions, componentPermissions, "allowed_tools", condition, true)
	}

	f.instructionLines(d, start, condition)
}

func (f *repoFile) instructionLines(d document.File, start int, condition string) {
	text := f.file.Content()
	for line := range strings.SplitAfterSeq(text[start:], "\n") {
		if !f.step(true) {
			return
		}

		at := start
		start += len(line)

		body := strings.TrimSpace(line)
		if body == "" {
			continue
		}

		kind, _ := d.Context(source.Span{Start: at, End: at + len(strings.TrimRight(line, "\r\n"))})
		if kind == "fenced-code" || kind == "indented-code" {
			continue
		}

		body = strings.TrimSpace(strings.TrimPrefix(body, "- "))
		if strings.HasPrefix(body, "@") && !strings.ContainsAny(body, " \t") && (f.host == report.HostClaudeCode || f.host == report.HostGeminiCLI) {
			i := f.span(at, start, componentInstruction, "import", condition, false, "")
			f.local(i, path.Dir(f.name), body[1:], "import", "explicit_import")

			continue
		}

		lower := strings.ToLower(body)
		for _, prefix := range []string{"run ", "always run ", "execute ", "please run ", "запусти ", "выполни "} {
			if !strings.HasPrefix(lower, prefix) {
				continue
			}

			cmd := strings.TrimSpace(body[len(prefix):])

			cmd = strings.TrimSuffix(cmd, ".")
			if inner, ok := strings.CutPrefix(cmd, "`"); ok {
				cmd, _, _ = strings.Cut(inner, "`")
			}

			i := f.span(at, start, componentInstruction, "model_request", condition, true, "")
			f.command(i, f.root, cmd, nil)

			break
		}
	}

	if n := len(f.report.Entries); n == 0 || f.graph.Components[n-1].Path != f.name || f.graph.Components[n-1].Kind != componentInstruction {
		f.entry(nil, componentInstruction, "context", condition, false)
	}
}

// expandBase keeps an explicit client root separate from an overridden cwd.
// Reject generated shell syntax in a path rather than parsing it as a command.
func (f *repoFile) expandBase(i int, base, text string) string {
	root := f.root
	variable := "${CLAUDE_PROJECT_DIR}/"

	switch f.host {
	case "vscode":
		variable = "${workspaceFolder}/"
		root = f.workspaceBase
	case report.HostClaudeCode:
	case "github-action":
		variable = "${{ github.action_path }}/"
		root = path.Dir(f.name)
	default:
		return text
	}

	if !strings.Contains(text, variable) {
		return text
	}

	if root == "" || strings.ContainsAny(root, " \\{}$\"';&|()<>\n\t") {
		f.gap(i, "unknown_root_variable")
		return text
	}

	prefix := "./"

	if root != base {
		if base != "." {
			prefix = strings.Repeat("../", strings.Count(base, "/")+1)
		}

		if root != "." {
			prefix += root + "/"
		}
	}

	const maxExpandedPrefixBytes = 64 << 10

	if len(prefix)*strings.Count(text, variable) > maxExpandedPrefixBytes {
		f.gap(i, "path_expansion_limit")
		return text
	}

	return strings.ReplaceAll(text, variable, prefix)
}
