package harness

import (
	"path"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/hooktrace"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

// Physical bytes and syntax trees are shared. Interpretation also depends on
// which host imported a document or which working directory invoked a script.
type repoContext struct {
	name, host, base string
	depth            int
}

func (b *RepositoryBuilder) schedule(c repoContext) {
	key := c

	key.depth = 0
	if b.scheduled[key] {
		return
	}

	b.scheduled[key] = true
	if _, ok := b.documents[c.name]; ok {
		b.queue = append(b.queue, c)
	} else {
		b.requests[c.name] = append(b.requests[c.name], c)
	}
}

// Add resolves references against the sorted, immutable worktree inventory.
func (b *RepositoryBuilder) Add(d document.File, inventory []string) []string {
	b.names = inventory

	if len(b.documents) == 0 {
		for _, dir := range b.report.Worktrees {
			b.worktrees[dir] = true
		}
	}

	name := d.Artifact().Metadata().Path
	b.documents[name] = d
	b.queue = append(b.queue, b.requests[name]...)
	delete(b.requests, name)

	if host := artifact.RepositoryHost(name); host != "" {
		b.schedule(repoContext{name: name, host: host, base: repoRoot(name)})
	}

	start := len(b.links)
	for len(b.queue) > 0 && b.step(true) {
		c := b.queue[0]
		b.queue = b.queue[1:]
		b.interpret(b.documents[c.name], c)
	}

	names := make([]string, 0, len(b.links)-start)
	for _, link := range b.links[start:] {
		if link.role != report.RelationDependsOn {
			names = append(names, link.name)
		}
	}

	return names
}

func (f *repoFile) follow(i int, base, p, role string) {
	host := ""

	switch role {
	case "import":
		if path.Ext(p) != ".md" && path.Ext(p) != ".mdc" {
			f.gap(i, "unsupported_import_format")
			return
		}

		host, base = f.host, f.root
	case "implementation", "model_instruction", "script_import", "script_call":
		switch path.Ext(p) {
		case ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash":
			host = "local-script"
		}
	case "component":
		if artifact.RepositoryHost(p) != "" {
			return
		}

		host, base = f.host, f.root
	}

	if host == "" {
		return
	}

	const maxFollowDepth = 128
	if f.depth >= maxFollowDepth {
		f.gap(i, "dependency_depth_limit")
		return
	}

	f.schedule(repoContext{p, host, base, f.depth + 1})
}

func (f *repoFile) script(d document.File) {
	for _, u := range d.Units() {
		if u.Origin != "file" {
			continue
		}

		f.unit = u
		switch tree := u.Tree.(type) {
		case parse.ShellTree:
			if tree.Tree != nil {
				f.shellLinks(tree.Tree)
			}
		case scriptsyntax.Tree:
			f.scriptLinks(tree.Root)
		}
	}
}

func (f *repoFile) scriptEntry(span source.Span, event string) int {
	s, err := f.unit.View.Original(span)
	if err != nil || s.Start < 0 || s.End > len(f.file.Content()) || s.End < s.Start {
		f.invalid("source_mapping_failed")
		return -1
	}

	return f.span(s.Start, s.End, componentScript, event, "requires_caller", false, "")
}

func (f *repoFile) shellLinks(tree *shellsyntax.File) {
	knownBase := true

	for _, s := range tree.Statements {
		for _, cmd := range s.Commands {
			if !f.step(true) {
				return
			}

			if len(cmd.Words) == 0 {
				continue
			}

			name, _ := hooktrace.SymbolicWord(cmd.Words[0], f.host, false)
			switch name {
			case "cd", "pushd", "popd":
				knownBase = false
			case "source", ".", "sh", "bash", "node", "python", "python3":
				f.shellLink(cmd, name, knownBase)
			default:
				if strings.HasPrefix(name, "./") || strings.HasPrefix(name, "../") {
					f.shellLink(cmd, name, knownBase)
				}
			}
		}
	}
}

func (f *repoFile) shellLink(cmd *shellsyntax.Command, name string, knownBase bool) {
	i := f.scriptEntry(cmd.Span, "script_call")
	if !knownBase {
		f.gap(i, "unknown_working_directory")
		return
	}

	words := make([]string, 0, len(cmd.Words))
	for _, w := range cmd.Words {
		text, ok := hooktrace.SymbolicWord(w, f.host, false)
		if !ok {
			f.gap(i, "dynamic_argument")
			return
		}

		words = append(words, text)
	}

	if name == "source" || name == "." {
		if len(words) < 2 {
			f.gap(i, "missing_source_operand")
			return
		}

		f.local(i, f.root, words[1], "script_call", "shell_source")

		return
	}

	p, _, reason := commandOperand(words)
	if reason != "" {
		f.gap(i, reason)
		return
	}

	f.local(i, f.root, p, "script_call", "shell_literal")
}

func (f *repoFile) scriptLinks(n *scriptsyntax.Node) {
	if n == nil || !f.step(true) {
		return
	}

	switch n.Kind {
	case scriptsyntax.KindImportStatement, scriptsyntax.KindExportStatement:
		if src := n.Child("source"); src != nil {
			f.module(src)
		}
	case scriptsyntax.KindCallExpression:
		fn := f.nodeText(n.Child("function"))
		if fn == "require" || fn == "import" {
			if args := n.Child("arguments"); args != nil && len(args.Children) == 3 {
				f.module(args.Children[1])
			} else {
				f.dynamicModule(n)
			}
		}
	}

	for _, c := range n.Children {
		f.scriptLinks(c)
	}
}

func (f *repoFile) nodeText(n *scriptsyntax.Node) string {
	text := f.unit.View.Text()
	if n == nil || n.Start < 0 || n.End < n.Start || n.End > len(text) {
		return ""
	}

	return text[n.Start:n.End]
}

func (f *repoFile) dynamicModule(n *scriptsyntax.Node) {
	i := f.scriptEntry(source.Span{Start: n.Start, End: n.End}, "script_import")
	f.gap(i, "dynamic_module")
}

func (f *repoFile) module(n *scriptsyntax.Node) {
	text := f.nodeText(n)
	if n.Kind != scriptsyntax.KindString || len(text) < 3 || strings.Contains(text, "\\") {
		f.dynamicModule(n)
		return
	}

	p := text[1 : len(text)-1]
	if !strings.HasPrefix(p, ".") && !path.IsAbs(p) {
		return
	}

	i := f.scriptEntry(source.Span{Start: n.Start, End: n.End}, "script_import")
	if path.Ext(p) == "" {
		f.gap(i, "module_extension_unverified")
		return
	}

	f.local(i, path.Dir(f.name), p, "script_import", "literal_module")
}
