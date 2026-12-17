package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/skarm/scout/internal/commands/output"
	"github.com/skarm/scout/internal/yamlout"
	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"

	"golang.org/x/term"
)

const (
	yamlFormat   report.Format = "yaml"
	prettyFormat report.Format = "pretty"
)

func structuredFormat(format string) bool { return format == "json" || format == string(yamlFormat) }

func parseStructuredArgs(name string, args []string, stderr io.Writer) (string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String(flagFormat, "json", "output format")
	if err := parseFlags(fs, args); err != nil {
		return "", err
	}

	if fs.NArg() != 0 {
		return "", errors.New(name + " accepts --format json|yaml and no positional arguments")
	}

	return *format, nil
}

func writeStructured(w io.Writer, format string, value any) error {
	if format == string(yamlFormat) {
		return yamlout.Write(w, value)
	}

	data, err := json.Marshal(value)
	if err != nil {
		return err
	}

	_, err = io.Copy(w, bytes.NewReader(append(data, '\n')))

	return err
}

type destination struct {
	format report.Format
	path   string
}

func cliFormat(value string, allowPretty bool) (report.Format, error) {
	if value == string(yamlFormat) {
		return yamlFormat, nil
	}

	if allowPretty && value == string(prettyFormat) {
		return prettyFormat, nil
	}

	return report.ParseFormat(value)
}

func (r *request) protectedInputs() []string {
	inputs := r.localInputs()

	inputs = append(inputs, r.publicationInputs...)
	for _, name := range []string{r.configPath, r.settings.BaselinePath, r.settings.ExtraRulesPath, r.settings.OSVCachePath, r.settings.OSVSnapshotDir, r.settings.RulepackPath} {
		if name != "" {
			inputs = append(inputs, name)
		}
	}

	return inputs
}

func (r *request) outputs(allowPretty bool) ([]destination, error) {
	if r.format == "auto" && (r.output == "" || r.output == "-") {
		r.format = "text"
	}

	if r.format == "auto" {
		r.format = extensionFormat(r.output)
		if r.format == "" && !r.settingsFlags[flagFormat] {
			r.format = "text"
		}

		if r.format == "" {
			return nil, errors.New("--format auto requires a known output extension")
		}
	}

	if r.output == "-" && !r.repo.approve {
		r.output = ""
	}

	format, err := cliFormat(r.format, allowPretty)
	if err != nil {
		return nil, err
	}

	outputs := []destination{{format: format, path: r.output}}
	for _, entry := range r.reports {
		kind, path, ok := strings.Cut(entry, "=")
		if !ok {
			kind, path = extensionFormat(entry), entry
		}

		if kind == "" || path == "" {
			return nil, errors.New("report must be format=path")
		}

		format, err := cliFormat(kind, allowPretty)
		if err != nil {
			return nil, err
		}

		outputs = append(outputs, destination{format: format, path: path})
	}

	return resolveOutputs(outputs, r.protectedInputs())
}

func (r *request) publish(ctx context.Context, outputs []destination, doc report.PreparedDocument, stdout io.Writer) error {
	// The immutable document was validated before publication. Each destination
	// is independently atomic; several files are not a filesystem transaction.
	return r.publishOutputs(ctx, outputs, stdout, func(w io.Writer, format report.Format) error {
		if format == prettyFormat {
			return doc.WritePretty(w, prettyColorEnabled(w), policy.PreparedCode(doc))
		}

		if format == report.Markdown && r.compare.IncludeCapabilities {
			return doc.WritePRSummary(w, r.pr)
		}

		if r.prettyJSON && format == report.JSON {
			return doc.WriteIndentedJSON(w)
		}

		return doc.Write(w, format)
	})
}

func (r *request) publishFailure(ctx context.Context, outputs []destination, operation report.Operation, problem report.Problem, stdout io.Writer) error {
	return r.publishOutputs(ctx, outputs, stdout, func(w io.Writer, format report.Format) error {
		if format == prettyFormat {
			format = report.Text
		}

		return report.WriteFailure(w, format, operation, problem)
	})
}

func prettyColorEnabled(w io.Writer) bool {
	file, ok := w.(*os.File)

	return ok && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && term.IsTerminal(int(file.Fd()))
}

func (r *request) publishOutputs(ctx context.Context, outputs []destination, stdout io.Writer, render func(io.Writer, report.Format) error) error {
	var failures []error

	for _, out := range outputs {
		write := func(w io.Writer) error {
			if out.format != yamlFormat {
				return render(w, out.format)
			}

			var data bytes.Buffer
			if err := render(&data, report.JSON); err != nil {
				return err
			}

			return yamlout.WriteJSON(w, data.Bytes())
		}

		var err error
		if out.path == "" {
			err = write(stdout)
		} else {
			err = output.Write(ctx, out.path, r.protectedInputs(), write)
		}

		if err != nil {
			failures = append(failures, err)
		}
	}

	return errors.Join(failures...)
}

func resolveOutputs(outputs []destination, inputs []string) ([]destination, error) {
	paths := make([]string, len(outputs))
	for i, out := range outputs {
		paths[i] = out.path
	}

	resolved, err := output.ValidateAll(paths, inputs)
	if err != nil {
		return nil, err
	}

	for i := range outputs {
		outputs[i].path = resolved[i]
	}

	return outputs, nil
}

func extensionFormat(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		return "json"
	case ".yaml", ".yml":
		return "yaml"
	case ".sarif":
		return "sarif"
	case ".md", ".markdown":
		return "markdown"
	case ".txt":
		return "text"
	default:
		return ""
	}
}
