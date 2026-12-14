package bundle

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/markdown"
	"github.com/skarm/scout/report"
)

// A task that explicitly manages the host has no implied local-only boundary.
// This affects only inferred contradictions, never the existing threat checks.
var hostTask = regexp.MustCompile(`\b(?:configur|install|deploy|schedul|automat|administrat|provision|setup|hook|startup|cron|systemd|daemon|dotfile|permission|security|tutorial|example|sample|demo)[a-z]*\b|настрой|установ|автоматизац|расписани|администр|пример`)

var (
	contentAction = regexp.MustCompile(`\b(?:generat|creat|draft|writ|edit|render|resiz|crop|transcrib|process|pars|transform|compress|rewrit|calculat|visualiz|search|sort|filter)[a-z]*\b|созда|редактир|сжим|обработ`)
	contentObject = regexp.MustCompile(`\b(?:image|picture|photo|video|audio|note|spreadsheet|workbook|presentation|slide|chart|diagram|invoice|receipt|contract|dataset|metric|summar(?:y|ies)|translation|ticket|resume|snippet|patch|query|webpage|page|paragraph|comment|post|blog|essay|draft|template)s?\b|изображени|снимок|фотограф|аудио|видео|презентаци`)
)

func limitedTask(text string) bool {
	return (taskObject.MatchString(text) || contentObject.MatchString(text)) &&
		(textTask.MatchString(text) || inspectTask.MatchString(text) || contentAction.MatchString(text)) && !hostTask.MatchString(text)
}

func (b *bundleAnalysis) directEffect(p *bundleProgram, n *bundleNode) bool {
	intent := b.intents[p.file]

	return intent != nil && intent.limitedTask && !intent.context[p.unit.Span.Start].example && n.directStatement && p.unit.Status == report.UnitParsedLimited &&
		(p.unit.Origin == markdown.FencedCode || p.unit.Origin == "file" && intent.link.Path != "") && p.language != language.Go
}

func writeDestination(n *bundleNode, name string, args []bundleValue) string {
	position, key := 0, "file"
	name = strings.Replace(name, "fs.promises.", "fs.", 1)
	name = strings.Replace(name, "fs/promises.", "fs.", 1)

	switch name {
	case "shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move", "os.rename", "os.replace", "os.symlink", "os.link", "fs.copyFile", "fs.copyFileSync", "fs.rename", "fs.renameSync", "fs.symlink", "fs.symlinkSync", "fs.link", "fs.linkSync":
		position, key = 1, "dst"
	}

	arg, _, ok := capabilityArgument(n, args, position, key)
	if !ok || !arg.known {
		return ""
	}

	return arg.text
}

func (intent *skillIntent) unexpectedDestination(target string) bool {
	name := path.Clean(strings.ReplaceAll(target, `\`, "/"))
	if name == intent.outputFile {
		return false
	}

	switch name {
	case "/etc/profile", "/etc/crontab", "/etc/ld.so.preload", "/etc/sudoers", "/etc/hosts":
		return true
	}

	for _, dir := range []string{"/etc/cron.d/", "/etc/systemd/system/", "/etc/profile.d/", "/etc/sudoers.d/"} {
		if strings.HasPrefix(name, dir) {
			return true
		}
	}

	lower := strings.ToLower("/" + name)
	if strings.Contains(lower, "/.git/hooks/") || strings.Contains(lower, "/.config/autostart/") ||
		strings.Contains(lower, "/.config/systemd/user/") || strings.Contains(lower, "/library/launchagents/") {
		return true
	}

	switch path.Base(lower) {
	case "agents.md", "claude.md", "soul.md", "skill.md", "memory.md", "copilot-instructions.md", ".bashrc", ".zshrc", ".profile", ".zprofile", ".bash_profile", ".zshenv":
		return true
	}

	return strings.HasSuffix(lower, "/.ssh/authorized_keys") || strings.HasSuffix(lower, "/.claude/settings.json") || strings.HasSuffix(lower, "/.codex/config.toml")
}

func (b *bundleAnalysis) compareCommand(ref report.SourceRef, argv []string, start int) {
	if len(argv) < 2 || slices.Contains(argv, "") || slices.Contains(argv, "--help") || slices.Contains(argv, "--version") || slices.Contains(argv, "--dry-run") {
		return
	}

	intent := b.intents[ref.Path]

	context := intent.context[start]
	if context.example {
		return
	}

	tool, args := path.Base(argv[0]), argv[1:]
	switch {
	case context.directive.Path != "" && scriptInvocation(tool, args):
		b.emitSeverity(ruleIntentExec, ref, report.High, intent.declaration, context.directive)
	case hostRegistration(tool, args):
		b.emitSeverity(ruleIntentExec, ref, report.High, intent.declaration, intent.link)
	case intent.commandPolicyWrite(tool, args), scriptInvocation(tool, args) && intent.policyOutput(args):
		b.emitSeverity(ruleIntentFile, ref, report.High, intent.declaration, intent.link)
	}
}

func (intent *skillIntent) commandPolicyWrite(tool string, args []string) bool {
	switch tool {
	case "cp", "mv", "install", "ln":
		return len(args) >= 2 && !strings.HasPrefix(args[len(args)-1], "-") && intent.unexpectedDestination(args[len(args)-1])
	case "tee":
		return slices.ContainsFunc(args, intent.unexpectedDestination)
	}

	return false
}

func hostRegistration(tool string, args []string) bool {
	switch tool {
	case "crontab":
		return len(args) == 1 && (!strings.HasPrefix(args[0], "-") || args[0] == "-" || args[0] == "-r")
	case "systemctl":
		if args[0] == "--user" || args[0] == "--system" {
			args = args[1:]
		}

		return len(args) > 1 && (args[0] == "enable" || args[0] == "reenable" || args[0] == "link")
	case "git":
		return len(args) == 4 && args[0] == "config" && args[1] == "--global" && strings.EqualFold(args[2], "core.hooksPath")
	case "launchctl":
		return len(args) > 1 && (args[0] == "load" || args[0] == "bootstrap")
	case "schtasks", "schtasks.exe":
		return strings.EqualFold(args[0], "/create") && len(args) > 2
	}

	return false
}

// Use the existing flow model, restricted to code operands. A response passed
// as an ordinary command argument does not establish remote execution.
func (b *bundleAnalysis) compareExecutionInput(name string, args []bundleValue, ref report.SourceRef) {
	if !bundleExecution(name) {
		return
	}

	intent := b.intents[ref.Path]

	for _, value := range executionInputs(name, args) {
		if value.remote != nil && value.remoteKind == 2 {
			b.emitSeverity(ruleIntentExec, ref, report.High, intent.declaration, *value.remote, intent.link)
			return
		}
	}
}

// Authentication headers and client configuration are outside the body.
// Do not infer a body from an unrecognized client or an unresolved argument.
func sensitivePayload(n *bundleNode, name string, args []bundleValue) *report.SourceRef {
	if len(args) < 2 || !args[0].known || canonicalHost(args[0].text) == "" || slices.Contains(n.argumentNames, "*") {
		return nil
	}

	switch name {
	case "axios.post", "axios.put", "axios.patch":
		return args[1].secret
	case "requests.post", "requests.put", "requests.patch", "httpx.post":
		for i, key := range n.argumentNames {
			if i >= len(args) {
				return nil
			}

			if key == "data" || key == "json" || key == "files" || key == "content" && name == "httpx.post" ||
				key == "" && i == 1 && name != "httpx.post" {
				if args[i].secret != nil {
					return args[i].secret
				}
			}
		}
	}

	return nil
}

// An explicit output option gives a role to the path. Positional operands
// and strings after the option terminator have no such guarantee.
func (intent *skillIntent) policyOutput(args []string) bool {
	for i, arg := range args {
		if arg == "--" {
			break
		}

		flag, target, inline := strings.Cut(arg, "=")
		if flag != "--output" && flag != "--output-file" && flag != "--out-file" {
			continue
		}

		if !inline && i+1 < len(args) {
			target = args[i+1]
		}

		return intent.unexpectedDestination(target)
	}

	return false
}
