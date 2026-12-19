package rootfs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Absolute preserves Unix parent traversals until symlinks are resolved.
// Cleaning link/../file before following link can select a different file.
func Absolute(name string) (string, error) {
	if name == "" {
		return "", errors.New("empty filesystem path")
	}

	if filepath.Separator != '/' {
		// Windows resolves drive-relative paths and parent traversals in Abs.
		return filepath.Abs(name)
	}

	if filepath.IsAbs(name) {
		return name, nil
	}

	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}

	return wd + "/" + name, nil
}

// AbsoluteTarget makes an operator-selected target absolute without
// resolving symlinks or requiring the target to exist.
func AbsoluteTarget(name string) (string, error) {
	absolute, err := Absolute(name)
	if err != nil {
		return "", err
	}

	return CleanTarget(absolute), nil
}

// CleanTarget removes redundant separators and dot components, keeping
// Unix parent traversals and the final component for no-follow opens.
func CleanTarget(name string) string {
	if filepath.Separator != '/' {
		return filepath.Clean(name)
	}

	var path strings.Builder

	for part := range strings.SplitSeq(name, "/") {
		if part == "" || part == "." {
			continue
		}

		if path.Len() > 0 || filepath.IsAbs(name) {
			path.WriteByte('/')
		}

		path.WriteString(part)
	}

	if path.Len() > 0 {
		return path.String()
	}

	return filepath.Clean(name)
}

// Resolve follows the entire existing path, including the final component.
func Resolve(name string) (string, error) {
	path, err := Absolute(name)
	if err != nil {
		return "", err
	}

	return filepath.EvalSymlinks(path)
}

// ResolveParent follows only the parent directories. The caller must enforce
// its own policy for the final file, which may not exist yet.
func ResolveParent(name string) (string, error) {
	path, err := Absolute(name)
	if err != nil {
		return "", err
	}

	dir, base := filepath.Split(path)
	if base == "" || base == "." || base == ".." {
		return "", errors.New("path must name a file")
	}

	parent, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}

	return filepath.Join(parent, base), nil
}
