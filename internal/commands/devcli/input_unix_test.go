//go:build linux || darwin || freebsd

package devcli_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/skarm/scout/internal/commands/devcli"
)

const fifoTestTimeout = 2 * time.Second

const evaluationCorpusJSON = `{"schema_version":1,"kind":"authored_regression_not_holdout","cases":[{"id":"doc","category":"docs","label":"benign","path":"README.txt","content":"ordinary text"}]}`

func TestEvaluationResolvesParentAfterSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "actual", "child")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "alias")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "actual", "corpus.json"), []byte(evaluationCorpusJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, diag bytes.Buffer
	args := []string{"evaluate", "--profile=custom", link + "/../corpus.json"}
	if code := devcli.Run(t.Context(), args, &out, &diag); code != 0 {
		t.Fatalf("evaluate exited %d: %s", code, diag.String())
	}
}

func TestEvaluationRejectsFIFOInputsWithoutWaitingForWriter(t *testing.T) {
	root := t.TempDir()
	fifo := filepath.Join(root, "input.fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	corpus := filepath.Join(root, "corpus.json")
	if err := os.WriteFile(corpus, []byte(evaluationCorpusJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"evaluate", "--profile=custom", "--timeout=50ms", fifo},
		{"evaluate", "--llm-config=" + fifo, "--allow-source-upload", "--timeout=50ms", corpus},
	} {
		done := make(chan int, 1)
		go func() {
			var out, diag bytes.Buffer
			done <- devcli.Run(t.Context(), args, &out, &diag)
		}()
		select {
		case code := <-done:
			if code != 2 {
				t.Fatalf("nonregular input accepted: exit %d", code)
			}
		case <-time.After(fifoTestTimeout):
			// Release a regressed blocking open so the test never leaves a reader
			// behind. A regular-file-only implementation needs no writer.
			writer, err := os.OpenFile(fifo, os.O_RDWR|unix.O_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			_ = writer.Close()
			select {
			case <-done:
			case <-time.After(fifoTestTimeout):
				t.Fatal("evaluation reader did not stop")
			}
			t.Fatal("evaluation waited for a FIFO writer outside its deadline")
		}
	}
}

func TestReplayRejectsFIFOInputsWithoutWaitingForWriter(t *testing.T) {
	root := t.TempDir()
	fifo := filepath.Join(root, "input.fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan int, 1)
	go func() {
		var out, diag bytes.Buffer
		done <- devcli.Run(ctx, []string{"replay", "--input", fifo, "--output", filepath.Join(root, "result.jsonl")}, &out, &diag)
	}()
	select {
	case code := <-done:
		if code != 2 {
			t.Fatalf("nonregular replay input accepted: exit %d", code)
		}
	case <-time.After(time.Second):
		cancel()
		writer, err := os.OpenFile(fifo, os.O_RDWR|unix.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(fifoTestTimeout):
			t.Fatal("replay reader did not stop after FIFO release")
		}
		t.Fatal("replay waited for a FIFO writer and ignored cancellation")
	}
}
