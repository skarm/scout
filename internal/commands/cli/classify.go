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
	const (
		maxOutputTokens    = 256
		maxResponseBytes   = 64 << 10
		defaultTimeout     = time.Minute
		defaultMaxRequests = 64
		statusUnflagged    = "unflagged"
	)

	fs := flag.NewFlagSet("classify", flag.ContinueOnError)
	fs.SetOutput(diag)

	opts := review.HTTPOptions{MaxOutputTokens: maxOutputTokens, MaxResponseBytes: maxResponseBytes}
	fs.StringVar(&opts.Endpoint, flagLLMEndpoint, "", "trusted Chat Completions endpoint")
	fs.StringVar(&opts.Model, flagLLMModel, "", "explicit model identifier")
	fs.BoolVar(&opts.AllowLoopback, flagLLMAllowLoopback, false, "allow literal loopback endpoint")
	fs.DurationVar(&opts.Timeout, flagLLMTimeout, defaultTimeout, "timeout per model request")
	env := fs.String(flagLLMAPIKeyEnv, "", "optional key variable")
	grant := fs.Bool(flagAllowSourceUpload, false, "allow sending this skill to the selected endpoint")

	limit := fs.Int(flagLLMMaxRequests, defaultMaxRequests, "total classification and verification request budget")
	if err := parseFlags(fs, args); err != nil {
		return requestError(err, diag)
	}

	if fs.NArg() != 1 || *limit < 1 {
		return usageError(diag, "classify requires one SKILL.md and a positive request budget")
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

	if res.Status != statusUnflagged {
		return 1
	}

	return 0
}
