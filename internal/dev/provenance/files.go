package provenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/skarm/scout/internal/capture/rootfs"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
)

const (
	maxArtifactBytes     int64 = 512 << 20
	maxEvidenceTextBytes       = 16 << 20
)

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func projectRoot(root string) (string, error) {
	if root == "" {
		return "", errors.New("explicit project root required")
	}

	return rootfs.Resolve(root)
}

func relativePath(root, path string) (string, error) {
	if path == "" {
		return "", errors.New("explicit artifact path required")
	}

	if !filepath.IsAbs(path) {
		path = filepath.Join(root, filepath.FromSlash(path))
	}

	relative, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(relative) || relative == "." {
		return "", errors.New("artifact must be a local project file")
	}

	return filepath.ToSlash(relative), nil
}

func openFile(root, path string) (*os.File, error) {
	relative, err := relativePath(root, path)
	if err != nil {
		return nil, err
	}

	directory, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = directory.Close() }() // The root handle owns no pending writes.

	name := filepath.FromSlash(relative)

	info, err := directory.Stat(name)
	if err != nil {
		return nil, err
	}

	if !info.Mode().IsRegular() || info.Size() > maxArtifactBytes {
		return nil, errors.New("evidence must be a bounded regular file")
	}

	// Keep os.Root's confined symlink support. Nonblocking Unix opens also
	// prevent a swapped-in FIFO from waiting for a writer before the fd check.
	file, err := directory.OpenFile(name, os.O_RDONLY|evidenceReadFlags, 0)
	if err != nil {
		return nil, err
	}

	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxArtifactBytes {
		_ = file.Close() // Discard the rejected read-only input.
		return nil, errors.New("evidence must be a bounded regular file")
	}

	return file, nil
}

func artifactIdentity(ctx context.Context, root, path string) (artifact, error) {
	relative, err := relativePath(root, path)
	if err != nil {
		return artifact{}, err
	}

	file, err := openFile(root, relative)
	if err != nil {
		return artifact{}, err
	}
	defer func() { _ = file.Close() }() // The input file is read-only; read failures are handled separately.

	hash := sha256.New()
	input := boundedArtifact(ctx, file)

	if _, err = io.Copy(hash, input); err != nil {
		return artifact{}, err
	}

	if err = artifactReadStatus(ctx, input); err != nil {
		return artifact{}, err
	}

	return artifact{Path: relative, SHA256: hex.EncodeToString(hash.Sum(nil))}, nil
}

func boundedArtifact(ctx context.Context, reader io.Reader) *io.LimitedReader {
	return &io.LimitedReader{R: contextReader{ctx: ctx, reader: reader}, N: maxArtifactBytes + 1}
}

func artifactReadStatus(ctx context.Context, input *io.LimitedReader) error {
	if input.N <= 0 {
		return errors.New("evidence artifact byte limit")
	}

	return ctx.Err()
}

func readVerifiedArtifact(ctx context.Context, root string, expected artifact, read func(io.Reader) error) error {
	if !hexDigest(expected.SHA256, sha256HexLen) {
		return errors.New("invalid artifact digest")
	}

	relative, err := relativePath(root, expected.Path)
	if err != nil {
		return err
	}

	if relative != expected.Path {
		return errors.New("invalid artifact path")
	}

	file, err := openFile(root, relative)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }() // The input file is read-only; read failures are handled separately.

	// Bind validation to the exact bytes delivered to the parser.
	input, digest := boundedArtifact(ctx, file), sha256.New()
	if err = read(io.TeeReader(input, digest)); err != nil {
		return err
	}

	if err = artifactReadStatus(ctx, input); err != nil {
		return err
	}

	if hex.EncodeToString(digest.Sum(nil)) != expected.SHA256 {
		return fmt.Errorf("artifact changed: %s", expected.Path)
	}

	return nil
}

func sourceInventory(ctx context.Context, root string) ([]file, []file, error) {
	product, err := ScannerRuntimeFiles(ctx, root)
	if err != nil {
		return nil, nil, err
	}

	developer, err := DeveloperRuntimeFiles(ctx, root)
	if err != nil {
		return nil, nil, err
	}

	a, err := sourceHashes(ctx, root, product)
	if err != nil {
		return nil, nil, err
	}

	b, err := sourceHashes(ctx, root, developer)

	return a, b, err
}

// Recorded inventories describe the measured revision. Validate their shape
// without opening today's source files or requiring Go/Git to be installed.
func validateSourceInventories(inventories ...[]file) error {
	seen := map[string]bool{}

	for _, inventory := range inventories {
		if len(inventory) == 0 {
			return errors.New("missing recorded source inventory")
		}

		for _, source := range inventory {
			if !fs.ValidPath(source.Path) || source.Path == "." || strings.ContainsAny(source.Path, `\:`) || !hexDigest(source.SHA256, sha256HexLen) || seen[source.Path] {
				return errors.New("invalid or duplicate recorded source")
			}

			seen[source.Path] = true
		}
	}

	return nil
}

func sourceHashes(ctx context.Context, root string, paths []string) ([]file, error) {
	files := make([]file, 0, len(paths))
	for _, path := range paths {
		artifact, err := artifactIdentity(ctx, root, path)
		if err != nil {
			return nil, err
		}

		files = append(files, file{Path: artifact.Path, SHA256: artifact.SHA256})
	}

	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })

	return files, nil
}

func sourceState(ctx context.Context, root string) (string, bool, error) {
	command := exec.CommandContext(ctx, "git", "rev-parse", "HEAD")
	command.Dir = root
	command.Env = projectEnvironment()

	data, err := command.Output()
	if err != nil {
		return "", false, errors.New("cannot read source commit")
	}

	commit := strings.TrimSpace(string(data))
	if !hexDigest(commit, gitSHA1HexLen) && !hexDigest(commit, sha256HexLen) {
		return "", false, errors.New("invalid Git source commit")
	}

	command = exec.CommandContext(ctx, "git", "status", "--porcelain", "--untracked-files=normal")
	command.Dir = root
	command.Env = projectEnvironment()

	data, err = command.Output()
	if err != nil {
		return "", false, errors.New("cannot read worktree state")
	}

	return commit, len(bytes.TrimSpace(data)) != 0, nil
}

func readTextFile(root, path string) ([]byte, error) {
	file, err := openFile(root, path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }() // The input file is read-only; read failures are handled separately.

	return readEvidenceText(file)
}

func readEvidenceText(reader io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxEvidenceTextBytes+1))
	if err != nil {
		return nil, err
	}

	if len(data) > maxEvidenceTextBytes || !utf8.Valid(data) {
		return nil, errors.New("evidence text size/encoding limit")
	}

	return data, nil
}

func decodeStrict(data []byte, out any) error {
	if err := jsonconfig.ValidateSavedJSON(data); err != nil {
		return err
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	// Release evidence projects only the required fields of a larger schema.
	if _, projection := out.(*releaseEvidence); !projection {
		decoder.DisallowUnknownFields()
	}

	return decoder.Decode(out)
}

const (
	sha256HexLen  = sha256.Size * 2
	gitSHA1HexLen = 40
)

func hexDigest(text string, size int) bool {
	if len(text) != size || text != strings.ToLower(text) {
		return false
	}

	_, err := hex.DecodeString(text)

	return err == nil
}

func (r contextReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}

	return r.reader.Read(data)
}
