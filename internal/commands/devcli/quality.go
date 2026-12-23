package devcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/skarm/scout/internal/analysis/securitytext"
	"github.com/skarm/scout/internal/signatures"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/rulepack"
)

func qualityCommand(ctx context.Context, args []string, out, diag io.Writer) int {
	if len(args) == 0 || (args[0] != "validate" && args[0] != "test" && args[0] != "diff") {
		return failure(diag, errors.New("expected validate, test or diff"))
	}

	verb := args[0]
	fs := flag.NewFlagSet("pack "+verb, flag.ContinueOnError)
	fs.SetOutput(diag)
	kind := fs.String("type", "rules", "artifact type (rules)")

	var path, pin string
	if verb != "validate" {
		fs.StringVar(&path, "cases", "", "JSON array of id, text and expected matches")
	}

	if verb != "diff" {
		fs.StringVar(&pin, "sha256", "", "expected artifact SHA-256")
	}

	if err := fs.Parse(args[1:]); err != nil {
		return failure(diag, err)
	}

	if *kind != "rules" || verb == "validate" && fs.NArg() != 1 || verb == "test" && (fs.NArg() > 1 || fs.NArg() == 0 && pin != "") || verb == "diff" && fs.NArg() != 2 {
		return failure(diag, errors.New("invalid YARA artifact arguments"))
	}

	var cases []signatures.Case
	if verb != "validate" {
		if !readCases(path, &cases) || len(cases) == 0 {
			return failure(diag, errors.New("invalid YARA cases"))
		}
	}

	return runQuality(ctx, fs.Args(), pin, cases, out, diag)
}

func runQuality(ctx context.Context, paths []string, pin string, cases []signatures.Case, out, diag io.Writer) int {
	var results []signatures.Quality

	for i := range max(1, len(paths)) {
		o := signatures.DefaultOptions()
		o.Enabled = true

		if len(paths) > 0 {
			data, err := qualityInput(paths[i])
			if err != nil {
				return failure(diag, errors.New("cannot read rulepack artifact"))
			}

			pack, err := rulepack.Parse(data, pin)
			if err != nil {
				return failure(diag, err)
			}

			o.ExtraRules = pack.Rules
			o.Rulepack = &pack.Identity
		}

		q, err := signatures.Evaluate(ctx, o, cases, securitytext.Views)
		if err != nil {
			return failure(diag, err)
		}

		results = append(results, q)
	}

	last := results[len(results)-1]

	var value any = last
	if len(paths) == 2 {
		value = signatures.CompareQuality(results[0], last)
	}

	if ctx.Err() != nil || json.NewEncoder(out).Encode(value) != nil {
		return 2
	}

	if !last.Passed {
		return 1
	}

	return 0
}

func qualityInput(path string) ([]byte, error) {
	f, err := openInputFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, rulepack.MaxBytes+1))
	if len(data) > rulepack.MaxBytes {
		return nil, errors.New("YARA input too large")
	}

	return data, err
}

func readCases(path string, cases *[]signatures.Case) bool {
	data, err := qualityInput(path)
	if err != nil || jsonconfig.ValidateSavedJSON(data) != nil {
		return false
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	return dec.Decode(cases) == nil
}
