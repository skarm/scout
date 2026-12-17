package cli

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/skarm/scout/internal/commands/output"
	"github.com/skarm/scout/internal/distribution/integrations"
)

const flagBundle = "bundle"

func integrationExport(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("integrations export", flag.ContinueOnError)
	f.SetOutput(stderr)
	name := f.String(flagBundle, "", "integration to export")

	dest := f.String(flagOutput, "", "NEW ZIP path; never overwrites or installs")

	format := f.String(flagFormat, "json", "manifest stdout format")
	if e := parseFlags(f, args); e != nil {
		return requestError(e, stderr)
	}

	if f.NArg() != 0 {
		return usageError(stderr, "unexpected positional argument")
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
