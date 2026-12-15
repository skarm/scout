package cli

import (
	"context"
	"flag"
	"io"
	"os"
	"time"

	"github.com/skarm/scout/report"
	"github.com/skarm/scout/review"
)

// Classification is advisory. It never writes an admission decision or
// publishes a finding on the basis of an untrusted model response.
func classifyCommand(ctx context.Context, args []string, out, diag io.Writer) int {
	fs := flag.NewFlagSet("classify", flag.ContinueOnError)
	fs.SetOutput(diag)

	local := fs.Bool("local", false, "use the embedded offline classifier")

	opts := review.HTTPOptions{MaxOutputTokens: 256, MaxResponseBytes: 65536}
	fs.StringVar(&opts.Endpoint, flagLLMEndpoint, "", "trusted Chat Completions endpoint")
	fs.StringVar(&opts.Model, flagLLMModel, "", "explicit model identifier")
	fs.BoolVar(&opts.AllowLoopback, flagLLMAllowLoopback, false, "allow literal loopback endpoint")
	fs.DurationVar(&opts.Timeout, flagLLMTimeout, time.Minute, "timeout per model request")
	env := fs.String(flagLLMAPIKeyEnv, "", "optional key variable")
	grant := fs.Bool(flagAllowSourceUpload, false, "allow sending this skill to the selected endpoint")

	limit := fs.Int(flagLLMMaxRequests, 64, "total classification and verification request budget")
	if err := parseFlags(fs, args); err != nil {
		return requestError(err, diag)
	}

	if *local {
		if fs.NArg() != 1 || fs.NFlag() != 1 {
			return usageError(diag, "classify --local requires one SKILL.md and no service flags")
		}

		return classifyLocal(ctx, fs.Arg(0), out, diag)
	}

	if fs.NArg() != 1 || !*grant || *limit < 1 {
		return usageError(diag, "classify requires one SKILL.md, explicit --allow-source-upload and a positive request budget")
	}

	if *env != "" {
		opts.APIKey = os.Getenv(*env)
		if opts.APIKey == "" {
			return usageError(diag, "missing classifier credential")
		}
	}

	reviewer, err := review.NewSkillClassifier(opts, *grant)
	if err != nil {
		return requestError(err, diag)
	}

	data, err := readTrusted(fs.Arg(0), nil, int(report.DefaultCaptureLimits().MaxFileBytes))
	if err != nil {
		return usageError(diag, "cannot read bounded regular skill file")
	}

	res, err := reviewer.Classify(ctx, string(data), *limit)
	if err != nil && res.Schema == "" {
		return requestError(err, diag)
	}

	if writeStructured(out, "json", res) != nil || err != nil || !res.Complete {
		return 2
	}

	if res.Status != "unflagged" {
		return 1
	}

	return 0
}

func classifyLocal(ctx context.Context, path string, out, diag io.Writer) int {
	if err := ctx.Err(); err != nil {
		return requestError(err, diag)
	}

	data, err := readTrusted(path, nil, int(report.DefaultCaptureLimits().MaxFileBytes))
	if err != nil {
		return usageError(diag, "cannot read bounded regular skill file")
	}

	if err := ctx.Err(); err != nil {
		return requestError(err, diag)
	}

	res, err := review.ClassifyLocalSkill(string(data))
	if err != nil {
		return requestError(err, diag)
	}

	if err := ctx.Err(); err != nil {
		return requestError(err, diag)
	}

	if writeStructured(out, "json", res) != nil || ctx.Err() != nil {
		return 2
	}

	if res.Status == "review" {
		return 1
	}

	return 0
}
