package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/skarm/scout/internal/commands/cli"
)

func main() {
	// Return EPIPE to the publisher so it can finish independent reports.
	signal.Ignore(syscall.SIGPIPE)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr)

	stop()
	os.Exit(code)
}
