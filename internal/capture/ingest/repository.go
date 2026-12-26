package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/capture/rootfs"
	"github.com/skarm/scout/report"
)

const (
	maxIntegrityHashBytes = 64 << 20
	maxIndexMetadataBytes = 16 << 20
	maxIndexDirectories   = 32_768
)

type repositoryIndex struct {
	report        *report.Repository
	names         []string
	remaining     int64
	metadataBytes int
	directories   int
}

// ReadRepository enumerates before reading. The selector only sees captured
// bytes and can request further indexed files, never arbitrary filesystem paths.
func ReadRepository(ctx context.Context, target string, limits report.CaptureLimits, r *report.Repository, selectMore func(artifact.File, []string) []string) (artifact.Snapshot, error) {
	if err := limits.Validate(); err != nil {
		return artifact.Snapshot{}, err
	}

	info, err := inspectInput(target)
	if err != nil || !info.IsDir() {
		return artifact.Snapshot{}, errors.New("repository requires a local directory")
	}

	root, err := openCapturedDirectory(target, info)
	if err != nil {
		return artifact.Snapshot{}, err
	}

	defer func() { _ = root.Close() }()

	b := newBuilder(limits)
	idx := &repositoryIndex{report: r, remaining: maxIntegrityHashBytes}
	b.repository = idx
	err = b.walkDirectory(ctx, root)
	r.Enumerated = err == nil && b.complete

	sort.Strings(idx.names)
	r.IndexSHA256 = artifact.Hash([]byte(strings.Join(idx.names, "\x00")))

	if err == nil {
		err = b.captureRepository(ctx, root, selectMore)
	}

	if err != nil {
		b.complete = false
	}

	if r.Scope == report.RepositoryScopeFull && len(b.files)+len(b.skipped) == 0 && b.complete {
		err = errEmpty
	}

	return b.snapshot("directory"), err
}

func (b *builder) captureRepository(ctx context.Context, root *rootfs.Root, more func(artifact.File, []string) []string) error {
	idx := b.repository
	pending := map[string]bool{}

	queue := make([]string, 0, len(idx.names))
	for _, name := range idx.names {
		if artifact.RepositoryHost(name) != "" {
			queue = append(queue, name)
		} else {
			pending[name] = true
		}
	}

	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}

		name := queue[0]
		queue = queue[1:]

		n := len(b.files)
		if n >= b.limits.MaxFiles {
			b.skip(name, "file", codeFileCountLimit, messageFileCountLimit, -1)
			continue
		}

		b.captureFile(ctx, root, name)

		if len(b.files) == n {
			continue
		}

		if strings.HasPrefix(b.files[n].Content(), "version https://git-lfs.github.com/spec/v1\n") {
			b.issue("repository_lfs_pointer", name, "An entry or local dependency is a pointer. Its object was not downloaded.")
		}

		for _, next := range more(b.files[n], idx.names) {
			if pending[next] {
				delete(pending, next)
				queue = append(queue, next)
			}
		}
	}

	if idx.report.Scope == report.RepositoryScopeActivation {
		idx.report.Outside = len(pending)
		return ctx.Err()
	}

	for _, name := range idx.names {
		if !pending[name] {
			continue
		}

		if err := ctx.Err(); err != nil {
			return err
		}

		if len(b.files) >= b.limits.MaxFiles {
			b.issue(codeFileCountLimit, name, messageFileCountLimit)
			break
		}

		b.captureFile(ctx, root, name)
	}

	return ctx.Err()
}

func (idx *repositoryIndex) integrity(ctx context.Context, f *os.File, name string, before os.FileInfo) {
	item := report.RepositoryIntegrity{Path: name, Size: before.Size(), Status: "hash_budget_exceeded"}
	if item.Size >= 0 && item.Size < idx.remaining {
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(contextReader{ctx: ctx, reader: f}, item.Size+1))
		idx.remaining -= n
		after, statErr := f.Stat()

		item.Status = "hash_incomplete"
		if err == nil && statErr == nil && !changed(before, after, n) {
			item.Status = report.RepositoryHashOnly
			item.SHA256 = hex.EncodeToString(h.Sum(nil))
		}
	}

	idx.report.Integrity = append(idx.report.Integrity, item)
}
