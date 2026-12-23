// Package devcli contains developer maintenance commands, separate from Scout's
// input inspection CLI.
package devcli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/skarm/scout/internal/commands/output"
	"github.com/skarm/scout/internal/dev/maintenance"
	"github.com/skarm/scout/internal/dev/releasecheck"
)

const (
	flagBinary      = "binary"
	flagCorpus      = "corpus"
	flagInput       = "input"
	flagInspectOnly = "inspect-only"
	flagManifest    = "manifest"
	flagOutput      = "output"
	flagTimeout     = "timeout"
)

func Run(ctx context.Context, args []string, out, diag io.Writer) int {
	out = output.CheckedWriter(out)

	if len(args) == 0 {
		return failure(diag, errors.New("usage: scout-dev pack validate|pack test|pack diff|evaluate|hook-scenarios|corpus collect|corpus review-template|releasecheck|<maintenance-command> [flags]"))
	}

	switch args[0] {
	case "pack":
		return qualityCommand(ctx, args[1:], out, diag)
	case "provenance":
		return provenanceCommand(ctx, args[1:], out, diag)
	case "replay":
		return replayCommand(ctx, args[1:], out, diag)
	case "evaluate":
		return evaluate(ctx, args[1:], out, diag)
	case "hook-scenarios":
		return hookScenarios(ctx, args[1:], out, diag)
	case "corpus":
		return corpusCommand(ctx, args[1:], out, diag)
	case "releasecheck":
		return release(ctx, args[1:], out, diag)
	}

	if err := maintenance.Run(ctx, args, out, diag); err != nil {
		return failure(diag, err)
	}

	return 0
}
func failure(w io.Writer, err error) int { _, _ = fmt.Fprintln(w, err); return 2 }
func release(ctx context.Context, args []string, out, diag io.Writer) int {
	fs := flag.NewFlagSet("releasecheck", flag.ContinueOnError)
	fs.SetOutput(diag)
	binary := fs.String(flagBinary, "", "trusted Scout build artifact")

	inspect := fs.Bool(flagInspectOnly, false, "inspect linkage without execution")
	if err := fs.Parse(args); err != nil {
		return failure(diag, err)
	}

	if *binary == "" || fs.NArg() != 0 {
		return failure(diag, errors.New("--binary required"))
	}

	var (
		r   releasecheck.Report
		err error
	)
	if *inspect {
		r, err = releasecheck.Inspect(*binary)
	} else {
		r, err = releasecheck.Verify(ctx, *binary)
	}

	if err != nil {
		r.Issues = append(r.Issues, err.Error())
	}

	if err = json.NewEncoder(out).Encode(r); err != nil {
		return failure(diag, err)
	}

	if !r.Passed {
		return 2
	}

	return 0
}
