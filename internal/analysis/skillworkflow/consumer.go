package skillworkflow

import (
	"context"
	"errors"
	"path"
	"strings"

	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

type consumerSpec struct {
	tool, code, helper, argument, stdinPath, key string
	isolated, stdin                              bool
}

type readContract struct {
	key, path string
	stdin     bool
	span      source.Span
}

func parseConsumerCommand(ctx context.Context, command *shellsyntax.Command, text string, piped bool) (consumerSpec, bool) {
	args, literal := arguments(command, text)
	if !literal {
		return consumerSpec{}, false
	}

	spec := consumerSpec{stdin: piped}
	if len(command.Redirects) != 0 {
		if piped || len(command.Redirects) != 1 {
			return consumerSpec{}, false
		}

		var ok bool

		spec.stdinPath, ok = redirectedPath(command.Redirects, shellsyntax.RedirectInput, shellsyntax.StdinFD, text)
		if !ok || path.Ext(spec.stdinPath) != ".json" {
			return consumerSpec{}, false
		}

		spec.stdin = true
	}

	switch args[0] {
	case "jq":
		return jqConsumer(ctx, args[1:], spec)
	case "python", "python3":
		return programConsumer(args[1:], spec, language.Python, "-c")
	case "node":
		return programConsumer(args[1:], spec, language.JavaScript, "-e")
	default:
		return consumerSpec{}, false
	}
}

func jqConsumer(ctx context.Context, args []string, spec consumerSpec) (consumerSpec, bool) {
	if len(args) < 2 || len(args) > 3 || args[0] != "-e" && args[0] != "--exit-status" {
		return consumerSpec{}, false
	}

	key, ok := jqKey(ctx, args[1])
	if !ok {
		return consumerSpec{}, false
	}

	spec.tool, spec.key = "jq", key
	if len(args) == 3 && args[2] != "-" {
		spec.argument = args[2]
		return spec, !spec.stdin && path.Ext(spec.argument) == ".json"
	}

	return spec, spec.stdin
}

func programConsumer(args []string, spec consumerSpec, lang, inlineFlag string) (consumerSpec, bool) {
	spec.tool = lang
	if lang == language.Python {
		for len(args) > 0 && (args[0] == "-I" || args[0] == "-S") {
			spec.isolated = spec.isolated || args[0] == "-I"
			args = args[1:]
		}
	} else if len(args) > 0 && args[0] == "--input-type=commonjs" {
		spec.isolated = true
		args = args[1:]
	}

	if len(args) >= 2 && args[0] == inlineFlag {
		spec.code = args[1]
		args = args[2:]

		if !consumerCodeHint(lang, spec.code) {
			return consumerSpec{}, false
		}
	} else {
		if len(args) == 0 || lang == language.JavaScript && spec.isolated {
			return consumerSpec{}, false
		}

		var ok bool

		spec.helper, ok = localPath(args[0])
		if !ok || !consumerHelper(lang, spec.helper) {
			return consumerSpec{}, false
		}

		args = args[1:]
	}

	if len(args) > 1 || len(args) == 1 && (spec.stdin || path.Ext(args[0]) != ".json") {
		return consumerSpec{}, false
	}

	if len(args) == 1 {
		spec.argument = args[0]
	}

	return spec, true
}

func consumerCodeHint(lang, code string) bool {
	if lang == language.Python {
		return strings.Contains(code, "json") && strings.Contains(code, "load")
	}

	return strings.Contains(code, "JSON") && strings.Contains(code, "parse") && strings.Contains(code, "readFileSync")
}

func consumerHelper(lang, name string) bool {
	ext := path.Ext(name)
	if lang == language.Python {
		return ext == ".py"
	}

	return ext == ".js" || ext == ".cjs"
}

func (b *Batch) checkConsumer(ctx context.Context, inventory report.Artifact, spellings *pathSpellings, root string,
	spec consumerSpec, piped bool, result *report.SkillWorkflow,
) (readContract, report.SkillWorkflowReason) {
	reader := readContract{key: spec.key, path: spec.argument, stdin: spec.stdin}
	if spec.tool != "jq" {
		var reason report.SkillWorkflowReason

		reader, reason = b.programContract(ctx, inventory, spellings, root, spec, result)
		if reason != "" {
			return readContract{}, reason
		}
	}

	if reader.stdin {
		if !spec.stdin {
			return readContract{}, report.WorkflowLink
		}

		reader.path = spec.stdinPath
	}

	if piped {
		if !reader.stdin {
			return readContract{}, report.WorkflowLink
		}

		return reader, ""
	}

	name, ok := localPath(reader.path)
	if !ok || path.Ext(name) != ".json" {
		return readContract{}, report.WorkflowLink
	}

	reader.path = name

	return reader, ""
}

func (b *Batch) programContract(ctx context.Context, inventory report.Artifact, spellings *pathSpellings, root string,
	spec consumerSpec, result *report.SkillWorkflow,
) (readContract, report.SkillWorkflowReason) {
	code := spec.code

	var captured input

	if spec.helper != "" {
		helper, reason := b.helper(inventory, spellings, root, spec.helper, "")
		if reason != "" {
			return readContract{}, reason
		}

		code, captured = helper.file.Content(), helper
	}

	if reason := b.consumerRuntime(inventory, spellings, root, spec); reason != "" {
		return readContract{}, reason
	}

	backend, available := b.parsers.Lookup(spec.tool)
	if !available || spec.tool == language.Python && !frontend.BackendFor(spec.tool).Available {
		if spec.tool == language.Python && frontend.BackendFor(spec.tool).Available {
			return readContract{}, report.WorkflowParserDisabled
		}

		return readContract{}, report.WorkflowParserMissing
	}

	view, err := source.NewView(code, []source.Span{{Start: 0, End: len(code)}})
	if err != nil {
		return readContract{}, report.WorkflowSyntax
	}

	tree, err := backend.Parse(ctx, view)
	if err != nil {
		failure, known := errors.AsType[*parse.Failure](err)
		if known && failure.Category == parse.CodeLimit {
			return readContract{}, report.WorkflowLimit
		}

		// The Python projection keeps the operands of comparisons it cannot
		// model. The workflow recognizer confirms the exact membership syntax
		// before using those operands.
		if _, python := tree.(parse.PythonTree); !python || !known || failure.Category != parse.CodeUnsupportedSyntax {
			return readContract{}, report.WorkflowConsumer
		}
	}

	reader, ok := programRead(tree, code, spec)
	if !ok {
		return readContract{}, report.WorkflowConsumer
	}

	if spec.helper != "" {
		result.ConsumerSource = location(captured, reader.span)
		if result.ConsumerSource == nil {
			return readContract{}, report.WorkflowConsumer
		}
	}

	return reader, ""
}

func programRead(tree any, code string, spec consumerSpec) (readContract, bool) {
	switch typed := tree.(type) {
	case parse.PythonTree:
		return pythonRead(code, typed.Root, spec.argument)
	case scriptsyntax.Tree:
		return nodeRead(code, typed.Root, spec)
	default:
		return readContract{}, false
	}
}
