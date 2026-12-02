package cli

import (
	"io"

	"github.com/skarm/scout"
)

func profilesCommand(args []string, stdout, stderr io.Writer) int {
	format, err := parseStructuredArgs("profiles", args, stderr)
	if err != nil {
		return requestError(err, stderr)
	}

	if writeStructured(stdout, format, []scout.Profile{scout.Standard, scout.Review, scout.Custom}) != nil {
		return 2
	}

	return 0
}
