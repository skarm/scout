package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/skarm/scout/internal/capture/rootfs"
)

const (
	maxReleaseVersionBytes = 128
)

type target struct {
	name, label, binary, extension string
}

type entry struct {
	path, name string
	info       fs.FileInfo
	sha256     string
}

type candidate struct {
	target target
	files  []entry
}

const (
	privateOutputDirectoryMode = 0o700
	privateOutputFileMode      = 0o600
	archivedExecutableMode     = 0o755
)

func targets() []target {
	return []target{
		{name: "darwin-arm64", label: "macos-arm64", binary: "scout", extension: ".tar.gz"},
		{name: "linux-amd64", label: "linux-amd64", binary: "scout", extension: ".tar.gz"},
		{name: "windows-amd64", label: "windows-amd64", binary: "scout.exe", extension: ".zip"},
	}
}

func packageRelease(version, candidates, output string, allowMissing bool) (err error) {
	if !validVersion(version) {
		return errors.New("invalid release version")
	}

	candidates, err = rootfs.Resolve(candidates)
	if err != nil {
		return err
	}

	checked := make([]candidate, 0, len(targets()))
	for _, platform := range targets() {
		root := filepath.Join(candidates, "native-candidate-"+platform.name)
		if allowMissing {
			if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
				continue
			}
		}

		files, err := candidateFiles(root, platform.binary)
		if err != nil {
			return fmt.Errorf("%s: %w", platform.name, err)
		}

		checked = append(checked, candidate{target: platform, files: files})
	}

	if len(checked) == 0 {
		return errors.New("no native candidates to package")
	}

	output, err = createReleaseDirectory(output)
	if err != nil {
		return err
	}

	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(output))
		}
	}()

	var checksums strings.Builder

	for _, item := range checked {
		root := "scout-" + version + "-" + item.target.label
		name := root + item.target.extension
		path := filepath.Join(output, name)

		if item.target.extension == ".zip" {
			err = writeZIP(path, item.files)
		} else {
			err = writeTar(path, item.files)
		}

		if err != nil {
			return err
		}

		sum, err := digest(path)
		if err != nil {
			return err
		}

		_, _ = fmt.Fprintf(&checksums, "%s  %s\n", sum, name)
	}

	return os.WriteFile(filepath.Join(output, "SHA256SUMS"), []byte(checksums.String()), privateOutputFileMode)
}

// Creation, archive writes and failure cleanup must all use the same parent,
// including when an operator-selected path traverses a symlink followed by "..".
func createReleaseDirectory(output string) (string, error) {
	path, err := rootfs.AbsoluteTarget(output)
	if err != nil {
		return "", err
	}

	parent, _ := filepath.Split(path)
	if err := os.MkdirAll(parent, privateOutputDirectoryMode); err != nil {
		return "", err
	}

	resolved, err := rootfs.ResolveParent(path)
	if err != nil {
		return "", err
	}

	return resolved, os.Mkdir(resolved, privateOutputDirectoryMode)
}

func validVersion(value string) bool {
	if len(value) == 0 || len(value) > maxReleaseVersionBytes {
		return false
	}

	for index, char := range []byte(value) {
		alnum := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9'
		if !alnum && (index == 0 || char != '.' && char != '+' && char != '-') {
			return false
		}
	}

	return true
}

func candidateFiles(root, binary string) ([]entry, error) {
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() {
		return nil, errors.New("candidate root must be a directory")
	}

	files := make([]entry, 0, 1)

	for _, name := range []string{binary, "scout.sha256"} {
		path := filepath.Join(root, name)

		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("missing or nonregular candidate file: %s", name)
		}

		if name == binary {
			files = append(files, entry{path: path, name: name, info: info})
		}
	}

	checksum, err := os.ReadFile(filepath.Join(root, "scout.sha256")) //nolint:gosec // G304: fixed checksum filename in the operator-selected build artifact.
	if err != nil {
		return nil, err
	}

	expected := strings.Fields(string(checksum))

	actual, err := digest(filepath.Join(root, binary))
	if err != nil {
		return nil, err
	}

	if len(expected) != 2 || expected[1] != binary || expected[0] != actual {
		return nil, errors.New("candidate checksum mismatch")
	}

	files[0].sha256 = actual

	return files, nil
}

func digest(path string) (string, error) {
	file, err := os.Open(path) //nolint:gosec // G304: hashes an explicitly selected build artifact, never scanned input.
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }() // Read errors are checked; the input is never modified.

	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}

	return hex.EncodeToString(hash.Sum(nil)), nil
}

func writeTar(path string, files []entry) (err error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, privateOutputFileMode) //nolint:gosec // G304: creates a fixed archive name in this invocation's new output directory.
	if err != nil {
		return err
	}

	compressed := gzip.NewWriter(file)
	archive := tar.NewWriter(compressed)

	defer func() { err = errors.Join(err, archive.Close(), compressed.Close(), file.Close()) }()

	for _, item := range files {
		// Keep archive bytes stable across downloads with different file metadata.
		header := tar.Header{Name: item.name, Size: item.info.Size(), Mode: archivedExecutableMode, Typeflag: tar.TypeReg}

		if err = archive.WriteHeader(&header); err != nil {
			return err
		}

		if err = copyFile(archive, item); err != nil {
			return err
		}
	}

	return nil
}

func writeZIP(path string, files []entry) (err error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, privateOutputFileMode) //nolint:gosec // G304: creates a fixed archive name in this invocation's new output directory.
	if err != nil {
		return err
	}

	archive := zip.NewWriter(file)
	defer func() { err = errors.Join(err, archive.Close(), file.Close()) }()

	for _, item := range files {
		header := zip.FileHeader{
			Name:     item.name,
			Method:   zip.Deflate,
			Modified: time.Date(1980, time.January, 1, 0, 0, 0, 0, time.UTC), // Earliest DOS timestamp.
		}
		header.SetMode(archivedExecutableMode)

		writer, err := archive.CreateHeader(&header)
		if err != nil {
			return err
		}

		if err = copyFile(writer, item); err != nil {
			return err
		}
	}

	return nil
}

func copyFile(writer io.Writer, item entry) (err error) {
	file, err := os.Open(item.path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()

	info, err := file.Stat()
	if err != nil {
		return err
	}

	if !info.Mode().IsRegular() || info.Size() != item.info.Size() {
		return errors.New("candidate file changed before archiving")
	}

	hash := sha256.New()
	if _, err = io.CopyN(io.MultiWriter(writer, hash), file, info.Size()); err != nil {
		return err
	}

	if hex.EncodeToString(hash.Sum(nil)) != item.sha256 {
		return errors.New("candidate checksum changed during archiving")
	}

	return nil
}
