//go:build !coreonly && cgo

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/skarm/scout/internal/commands/cli"
)

func TestRepositoryLauncherRoundTrip(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte("Hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	args := []string{"scan", "-R", "--files", "all", "--coverage", "conservative", "--format", "json", "--", root}
	if status := cli.Run(t.Context(), args, &out, &stderr); status != 0 || checkResult(out.Bytes(), status, root, io.Discard) != 0 {
		t.Fatal(status, stderr.String())
	}
	if checkResult(out.Bytes(), 1, root, io.Discard) != 2 || checkResult(out.Bytes(), 0, root+"-other", io.Discard) != 2 {
		t.Fatal("mismatched report accepted")
	}
}

func TestRepositoryLargeReportR18(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte("Hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stream reportStream
	padding := bytes.Repeat([]byte(" "), 32<<10)
	for range 2049 {
		if _, err := stream.Write(padding); err != nil {
			t.Fatal(err)
		}
	}
	if stream.data.Len() != 1 {
		t.Fatal("indentation retained")
	}
	status := cli.Run(t.Context(), []string{"scan", "-R", "--format", "json", "--", root}, &stream, io.Discard)
	if status != 0 || checkResult(stream.data.Bytes(), status, root, io.Discard) != 0 {
		t.Fatal(status)
	}
	raw := stream.data.Bytes()
	for _, extra := range []string{`"unrecognized":true,`, `"SCHEMA":"scout.report/v1",`} {
		altered := bytes.Replace(raw, []byte("{"), []byte("{"+extra), 1)
		if checkResult(altered, 0, root, io.Discard) != 2 {
			t.Fatal("unexpected member accepted")
		}
	}
	if checkResult(append(raw, '{', '}'), 0, root, io.Discard) != 2 {
		t.Fatal("trailing data accepted")
	}
}
