// Package archiveutil validates bounded ZIP archives without extracting files.
package archiveutil

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"strings"

	"github.com/skarm/scout/internal/artifactpath"
	"github.com/skarm/scout/internal/syntax/filetype"
	"github.com/skarm/scout/report"
)

const (
	zipDescriptorFlag       = 1 << 3
	zipEncryptedFlag        = 1 << 0
	zipStrongEncryptionFlag = 1 << 6
)

// ZIP contains the validated member reader and the size format seen in its envelope.
type ZIP struct {
	*zip.Reader
	// ZIP64 reports whether the validated envelope uses ZIP64 records or fields.
	ZIP64 bool
}

// OpenZIP validates a bounded, single-disk archive with no preamble. The
// central-directory envelope is checked before archive/zip allocates its entry
// inventory. No member contents are decompressed by this function.
func OpenZIP(ctx context.Context, data []byte, maxEntries, maxPath, maxDepth int) (*zip.Reader, error) {
	z, err := openZIP(ctx, data, 0, maxEntries, maxPath, maxDepth, nil)
	if err != nil {
		return nil, err
	}

	return z.Reader, nil
}

// OpenZIPWithBudget also accepts Python zipapps. The trusted callback charges
// entries during envelope validation, including entries that fail validation.
func OpenZIPWithBudget(ctx context.Context, data []byte, maxEntries, maxPath, maxDepth int, visit func() error) (*ZIP, error) {
	return openZIP(ctx, data, filetype.PythonZipappOffset(data), maxEntries, maxPath, maxDepth, visit)
}

func openZIP(ctx context.Context, data []byte, preamble, maxEntries, maxPath, maxDepth int, visit func() error) (*ZIP, error) {
	if err := validateZIPArguments(ctx, maxEntries, maxPath, maxDepth); err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	header, err := readZIPDirectoryHeader(data, preamble, maxEntries)
	if err != nil {
		return nil, err
	}

	if err := header.validateRecords(ctx, data, visit); err != nil {
		return nil, err
	}

	zr, err := zip.NewReader(bytes.NewReader(data[header.base:]), int64(len(data)-header.base))
	if err != nil {
		return nil, err
	}

	if len(zr.File) != header.count {
		return nil, errors.New("ZIP reader disagrees with validated inventory")
	}

	names := artifactpath.Namespace{MaxNodes: maxEntries}
	entryPoint := preamble == 0

	for _, entry := range zr.File {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if err := validateZIPEntry(entry, &names, maxPath, maxDepth); err != nil {
			return nil, err
		}

		entryPoint = entryPoint || entry.Name == "__main__.py"
	}

	if !entryPoint {
		return nil, errors.New("missing root entry point in Python zipapp")
	}

	return &ZIP{Reader: zr, ZIP64: header.wide}, nil
}

func validateZIPArguments(ctx context.Context, maxEntries, maxPath, maxDepth int) error {
	if ctx == nil {
		return errors.New("invalid ZIP validation arguments")
	}

	for _, bound := range []struct{ value, minimum, maximum int }{{value: maxEntries, minimum: 0, maximum: report.MaxArtifactEntries}, {
		value:   maxPath,
		minimum: 1,
		maximum: report.MaxArtifactPathBytes,
	}, {
		value:   maxDepth,
		minimum: 1,
		maximum: report.MaxArtifactPathDepth,
	}} {
		if bound.value < bound.minimum || bound.value > bound.maximum {
			return errors.New("invalid ZIP validation arguments")
		}
	}

	return nil
}

func validateZIPEntry(entry *zip.File, names *artifactpath.Namespace, maxPath, maxDepth int) error {
	name := strings.TrimSuffix(entry.Name, "/")
	if err := artifactpath.Validate(name, maxPath, maxDepth); err != nil {
		return errors.New("unsafe ZIP path")
	}

	directory := strings.HasSuffix(entry.Name, "/")
	if err := names.Add(name, directory); err != nil {
		return err
	}

	mode := entry.Mode()
	if directory != mode.IsDir() || (!mode.IsRegular() && !mode.IsDir()) {
		return errors.New("ZIP link, special file or inconsistent directory")
	}

	return validateZIPEncoding(entry, directory)
}

func validateZIPEncoding(entry *zip.File, directory bool) error {
	if entry.Flags&(zipEncryptedFlag|zipStrongEncryptionFlag) != 0 {
		return errors.New("encrypted ZIP entry")
	}

	if entry.Method != zip.Store && entry.Method != zip.Deflate {
		return errors.New("unsupported ZIP compression")
	}

	if directory && entry.UncompressedSize64 != 0 {
		return errors.New("directory payload")
	}

	return nil
}
