package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/skarm/scout/internal/commands/output"
	"github.com/skarm/scout/internal/distribution/integrations"
)

const flagBundle = "bundle"

func integrationCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return integrationList(nil, stdout, stderr)
	}

	switch args[0] {
	case "list":
		return integrationList(args[1:], stdout, stderr)
	case "export":
		return integrationExport(ctx, args[1:], stdout, stderr)
	default:
		if strings.HasPrefix(args[0], "-") {
			return integrationList(args, stdout, stderr)
		}

		return usageError(stderr, "integrations supports list or export")
	}
}

func integrationExport(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("integrations export", flag.ContinueOnError)
	f.SetOutput(stderr)
	name := f.String(flagBundle, "", "agent-skill, claude-code, codex, pi, opencode, review-materials")

	dest := f.String(flagOutput, "", "NEW ZIP path; never overwrites or installs")

	format := f.String(flagFormat, "json", "manifest stdout format: json or yaml")
	if e := parseFlags(f, args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return 0
		}

		return 2
	}

	if f.NArg() != 0 || *dest == "" || !structuredFormat(*format) {
		return usageError(stderr, "integrations export requires an explicit bundle and a new output path and accepts --format json|yaml")
	}

	m, e := integrations.Inventory(*name)
	if e != nil {
		return usageError(stderr, "unknown bundle")
	}

	e = output.CreateNew(ctx, *dest, func(w io.Writer) error { return integrations.WriteZIP(w, *name) })
	if e != nil {
		_, _ = fmt.Fprintln(stderr, "integration export failed; existing files are never replaced")
		return 2
	}

	if e = writeStructured(stdout, *format, m); e != nil {
		return 2
	}

	return 0
}

func integrationList(args []string, stdout, stderr io.Writer) int {
	format, err := parseStructuredArgs("integrations list", args, stderr)
	if err != nil {
		return requestError(err, stderr)
	}

	var list []integrations.Manifest

	for _, name := range integrations.Names() {
		m, e := integrations.Inventory(name)
		if e != nil {
			_, _ = fmt.Fprintln(stderr, "integration inventory unavailable")
			return 2
		}

		list = append(list, m)
	}

	if e := writeStructured(stdout, format, list); e != nil {
		return 2
	}

	return 0
}
