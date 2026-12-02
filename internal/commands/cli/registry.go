package cli

import (
	"bytes"
	"context"
	"flag"
	"io"

	"github.com/skarm/scout/internal/commands/output"
	"github.com/skarm/scout/internal/distribution/registry"
)

const (
	flagAllowLoopback = "allow-loopback"
	flagEndpoint      = "endpoint"
	flagLatest        = "latest"
	flagMaxPages      = "max-pages"
	flagName          = "name"
)

func registryCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usageError(stderr, "registry requires fetch or compare")
	}

	switch args[0] {
	case "fetch":
		return fetchRegistry(ctx, args[1:], stdout, stderr)
	case "compare":
		return compareRegistry(ctx, args[1:], stdout, stderr)
	}

	return usageError(stderr, "unknown registry operation")
}

func fetchRegistry(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	o := registry.DefaultOptions()
	fs := flag.NewFlagSet("registry fetch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.Endpoint, flagEndpoint, o.Endpoint, "explicit registry servers endpoint")
	fs.StringVar(&o.Name, flagName, "", "exact server name; empty captures all records")
	fs.BoolVar(&o.LatestOnly, flagLatest, false, "select registry-asserted latest records per name")
	fs.BoolVar(&o.Download.Enabled, flagAllowDownload, false, "explicitly authorize registry HTTP requests")
	fs.BoolVar(&o.Download.AllowLoopback, flagAllowLoopback, false, "allow numeric loopback fixture endpoint")
	fs.IntVar(&o.MaxPages, flagMaxPages, o.MaxPages, "maximum registry pages")
	fs.Int64Var(&o.MaxBytes, flagMaxBytes, o.MaxBytes, "maximum aggregate response bytes")

	path := fs.String(flagOutput, "", "snapshot output file; default stdout")
	if err := parseFlags(fs, args); err != nil {
		return requestError(err, stderr)
	}

	if fs.NArg() != 0 {
		return usageError(stderr, "registry fetch takes no positional arguments")
	}

	call, cancel := context.WithTimeout(ctx, o.Download.Timeout)
	defer cancel()

	snapshot, err := registry.Fetch(call, o)
	if err != nil {
		return usageError(stderr, err.Error())
	}

	data, err := registry.EncodeSnapshot(snapshot)
	if err != nil {
		return usageError(stderr, err.Error())
	}

	if err := writeRegistrySnapshot(ctx, *path, data, stdout); err != nil {
		return usageError(stderr, "cannot publish registry snapshot")
	}

	return 0
}

func compareRegistry(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("registry compare", flag.ContinueOnError)
	fs.SetOutput(stderr)

	path := fs.String(flagOutput, "", "comparison output file; default stdout")

	format := fs.String(flagFormat, "json", "comparison format: json or yaml")
	if err := parseFlags(fs, args); err != nil {
		return requestError(err, stderr)
	}

	if fs.NArg() != 2 || !structuredFormat(*format) {
		return usageError(stderr, "registry compare requires previous and current snapshots and accepts --format json|yaml")
	}

	a, err := readRegistrySnapshot(fs.Arg(0))
	if err != nil {
		return usageError(stderr, "cannot read previous registry snapshot")
	}

	b, err := readRegistrySnapshot(fs.Arg(1))
	if err != nil {
		return usageError(stderr, "cannot read current registry snapshot")
	}

	diff, err := registry.Compare(ctx, a, b)
	if err != nil {
		return usageError(stderr, err.Error())
	}

	if err := writeOperatorOutput(ctx, *path, fs.Args(), *format, diff, stdout); err != nil {
		return usageError(stderr, "cannot publish registry comparison")
	}

	return 0
}

func readRegistrySnapshot(path string) (registry.Snapshot, error) {
	data, err := readTrusted(path, nil, registry.MaxSnapshotBytes)
	if err != nil {
		return registry.Snapshot{}, err
	}

	return registry.DecodeSnapshot(data)
}

func writeRegistrySnapshot(ctx context.Context, path string, data []byte, stdout io.Writer) error {
	write := func(w io.Writer) error {
		_, err := io.Copy(w, bytes.NewReader(data))
		return err
	}

	if path == "" {
		return write(stdout)
	}

	return output.Write(ctx, path, nil, write)
}

func writeOperatorOutput(ctx context.Context, path string, inputs []string, format string, value any, stdout io.Writer) error {
	write := func(w io.Writer) error { return writeStructured(w, format, value) }
	if path == "" {
		return write(stdout)
	}

	return output.Write(ctx, path, inputs, write)
}
