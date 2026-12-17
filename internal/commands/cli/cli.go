// Package cli is the command adapter for the public scanner, policy and report APIs.
package cli

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/skarm/scout"
	"github.com/skarm/scout/internal/commands/output"
	"github.com/skarm/scout/internal/signatures"
	"github.com/skarm/scout/report"
)

const usageNotes = `
Use -h or --help for help, -v or --version for the version.
Network and source upload require separate explicit grants. Configuration is never discovered in targets.
Place flags before inputs. Use -- before a variable or a path beginning with -.
Run scout -h for the complete flag reference; scout scan --help-all for scan defaults.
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

	return dispatch(ctx, args, output.CheckedWriter(stdout), stderr)
}

func helpCommand(ctx context.Context, args []string, out, diag io.Writer) int {
	if len(args) == 0 {
		return fullHelp(out)
	}

	return topicHelp(ctx, args, out, diag)
}

func versionCommand(_ context.Context, args []string, out, diag io.Writer) int {
	if len(args) > 0 {
		return usageError(diag, "version takes no arguments")
	}

	return writeText(out, scout.Version()+"\n")
}

func capabilityCommand(args []string, stdout, stderr io.Writer) int {
	format, err := parseStructuredArgs("capabilities", args, stderr)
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
}

func rulesCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	all := fs.Bool("all", false, "include optional rules")

	format := fs.String(flagFormat, "json", "output format")
	if err := parseFlags(fs, args); err != nil {
		return requestError(err, stderr)
	}

	if fs.NArg() != 0 {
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
	_, _ = io.WriteString(w, usage())

	return 2
}
