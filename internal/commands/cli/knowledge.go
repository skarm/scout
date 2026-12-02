package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/skarm/scout/knowledge"
)

const flagMode = "mode"

func knowledgeCommand(args []string, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("knowledge", flag.ContinueOnError)
	f.SetOutput(stderr)

	mode := f.String(flagMode, "", "print the exact trusted runtime prompt for a mode; default prints pack/catalog JSON")

	format := f.String(flagFormat, "json", "catalog format: json or yaml")
	if err := parseFlags(f, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}

		return 2
	}

	if f.NArg() != 0 || !structuredFormat(*format) || *mode != "" && *format != "json" {
		return usageError(stderr, "knowledge accepts --mode MODE for prompt text or --format json|yaml for the catalog")
	}

	if *mode != "" {
		p, e := knowledge.Prompt(*mode)
		if e != nil {
			return usageError(stderr, "unknown review mode")
		}

		if _, e = fmt.Fprint(stdout, p); e != nil {
			return 2
		}

		return 0
	}

	result := knowledge.Export()
	if *format == string(yamlFormat) {
		if err := writeStructured(stdout, *format, result); err != nil {
			return 2
		}

		return 0
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")

	if e := enc.Encode(result); e != nil {
		return 2
	}

	return 0
}
