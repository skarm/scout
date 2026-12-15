// Package cli is the command adapter for the public scanner, policy and report APIs.
package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/skarm/scout"
	"github.com/skarm/scout/internal/commands/output"
	"github.com/skarm/scout/internal/signatures"
	"github.com/skarm/scout/report"
)

const usage = `Usage:
  scout scan [flags] <target> [target...]
  scout scan [flags] --stdin NAME
  scout classify --local SKILL.md
  scout classify --allow-source-upload --llm-endpoint URL --llm-model MODEL [flags] SKILL.md
  scout compare [flags] <before> <after>
  scout snapshot create|compare|inspect --snapshot FILE [flags]
  scout discover [flags] [--scan -- <scan flags>]
  scout rules list [--all] [--format json|yaml]
  scout rules pack create|inspect [flags]
  scout profiles [--format json|yaml]
  scout capabilities [--format json|yaml]
  scout doctor [--format text|json|yaml]
  scout config validate [flags]
  scout baseline create|approve|renew [flags]
  scout policy shadow --report FILE --current FILE --trial FILE [flags]
  scout mcp [flags]
  scout mcp snapshot --source-id ID [--output FILE] <capture.json>
  scout knowledge [--mode MODE]
  scout integrations list|export [flags]
  scout registry fetch|compare [flags]
  scout attestation verify --public-key KEY --envelope DSSE --artifact FILE --subject NAME
  scout version | -v | --version
  scout help | -h | --help

Scan flags: --config FILE --profile standard|review|custom --format text|pretty|json|yaml|sarif|markdown
  --report FORMAT=PATH (repeatable) --workers N --timeout DURATION --fail-on SEVERITY
  --baseline FILE --allow-download --allow-osv-network --allow-source-upload
Network and source upload require separate explicit grants. Configuration is never discovered in targets.
Place flags before inputs. Use -- before a variable or a path beginning with -.
Run scout -h for the complete flag reference; scout scan -h for scan defaults.
Reports use scout.report/v1; snapshot comparisons use scout.environment-comparison/v1.
Stdout contains only the requested report, diagnostics go to stderr.
Exit: 0 complete/allow; 1 complete/review-or-block; 2 incomplete, invalid request or output failure.
`

func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if ctx == nil || stdout == nil || stderr == nil {
		return 2
	}

	if len(args) == 0 {
		return usageError(stderr, "command required")
	}

	return inspectionCommand(ctx, args, output.CheckedWriter(stdout), stderr)
}

func inspectionCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	switch args[0] {
	case "scan", "batch":
		return scanCommand(ctx, args[1:], os.Stdin, stdout, stderr)
	case "classify":
		return classifyCommand(ctx, args[1:], stdout, stderr)
	case "compare":
		return compareCommand(ctx, args[1:], stdout, stderr)
	case "snapshot":
		return environmentSnapshotCommand(ctx, args[1:], stdout, stderr)
	case "discover":
		return discoverCommand(ctx, args[1:], stdout, stderr)
	case "doctor", "selftest":
		return selftest(ctx, args[1:], stdout, stderr)
	case "mcp":
		if len(args) > 1 && args[1] == "snapshot" {
			return mcpSnapshotCommand(ctx, args[2:], stdout, stderr)
		}

		return serveMCP(ctx, args[1:], os.Stdin, stdout, stderr)
	default:
		return operatorCommand(ctx, args, stdout, stderr)
	}
}

func operatorCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	switch args[0] {
	case "rules":
		return rulesCommand(ctx, args[1:], stdout, stderr)
	case "config":
		return configCommand(ctx, args[1:], stdout, stderr)
	case "baseline":
		return baselineCommand(ctx, args[1:], stdout, stderr)
	case "policy":
		return policyCommand(ctx, args[1:], stdout, stderr)
	case "knowledge":
		return knowledgeCommand(args[1:], stdout, stderr)
	case "integrations":
		return integrationCommand(ctx, args[1:], stdout, stderr)
	case "profiles":
		return profilesCommand(args[1:], stdout, stderr)
	case "registry":
		return registryCommand(ctx, args[1:], stdout, stderr)
	case "attestation":
		return attestationCommand(ctx, args[1:], stdout, stderr)
	default:
		return informationalCommand(args, stdout, stderr)
	}
}

func informationalCommand(args []string, stdout, stderr io.Writer) int {
	switch args[0] {
	case "help", "-h", "--" + flagHelp:
		return fullHelp(stdout)
	case "version", "--" + flagVersion, "-v":
		if len(args) != 1 {
			return usageError(stderr, "version takes no arguments")
		}

		return writeText(stdout, scout.Version()+"\n")
	case "capabilities":
		format, err := parseStructuredArgs("capabilities", args[1:], stderr)
		if err != nil {
			return requestError(err, stderr)
		}

		if writeStructured(stdout, format, struct {
			Version    string                    `json:"version"`
			Parsers    []report.ParserCapability `json:"parsers"`
			Signatures signatures.Capability     `json:"signatures"`
		}{Version: scout.Version(), Parsers: scout.ParserCapabilities(), Signatures: signatures.Backend()}) != nil {
			return 2
		}

		return 0
	default:
		return usageError(stderr, "unknown command")
	}
}

func rulesCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "pack" {
		return rulepackCommand(ctx, args[1:], stdout, stderr)
	}

	if len(args) > 0 && args[0] == "list" {
		args = args[1:]
	}

	fs := flag.NewFlagSet("rules list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	all := fs.Bool("all", false, "include optional rules")

	format := fs.String(flagFormat, "json", "output format: json or yaml")
	if err := parseFlags(fs, args); err != nil {
		return requestError(err, stderr)
	}

	if fs.NArg() != 0 || !structuredFormat(*format) {
		return usageError(stderr, "rules list accepts --all and --format json|yaml")
	}

	if writeStructured(stdout, *format, scout.Rules(*all)) != nil {
		return 2
	}

	return 0
}

func writeText(w io.Writer, text string) int {
	if n, err := io.WriteString(w, text); err != nil || n != len(text) {
		return 2
	}

	return 0
}

func usageError(w io.Writer, message string) int {
	_, _ = fmt.Fprintln(w, message)
	_, _ = io.WriteString(w, usage)

	return 2
}
