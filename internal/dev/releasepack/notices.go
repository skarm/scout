package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

func releaseNotices(ctx context.Context, source string) ([]entry, error) {
	files, err := projectNotices(source)
	if err != nil {
		return nil, err
	}

	download := exec.CommandContext(ctx, "go", "mod", "download", "-json")
	download.Dir = source

	modules, err := download.Output()
	if err != nil {
		return nil, fmt.Errorf("go mod download: %w\n%s", err, modules)
	}

	verify := exec.CommandContext(ctx, "go", "mod", "verify")
	verify.Dir = source

	if result, err := verify.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("go mod verify: %w\n%s", err, result)
	}

	goFiles, err := moduleNotices(bytes.NewReader(modules))
	if err != nil {
		return nil, err
	}

	return append(files, goFiles...), nil
}

func projectNotices(source string) ([]entry, error) {
	files := make([]entry, 0, 2)

	for _, name := range []string{"LICENSE", "NOTICE"} {
		item, err := readNotice(filepath.Join(source, name), name)
		if err != nil {
			return nil, err
		}

		files = append(files, item)
	}

	tree, err := os.ReadDir(filepath.Join(source, "licenses"))
	if err != nil {
		return nil, err
	}

	for _, file := range tree {
		if filepath.Ext(file.Name()) != ".txt" {
			continue
		}

		name := path.Join("licenses", file.Name())

		item, err := readNotice(filepath.Join(source, filepath.FromSlash(name)), name)
		if err != nil {
			return nil, err
		}

		files = append(files, item)
	}

	if len(files) == 2 {
		return nil, errors.New("no project license texts found in licenses/")
	}

	return files, nil
}

func moduleNotices(input io.Reader) ([]entry, error) {
	var files []entry

	decoder := json.NewDecoder(input)

	for {
		var mod struct{ Path, Version, Dir, Sum string }

		err := decoder.Decode(&mod)
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return nil, err
		}

		archiveDir := "licenses/go-modules/" + mod.Path + "@" + mod.Version
		if mod.Path == "" || mod.Version == "" || mod.Sum == "" || !filepath.IsAbs(mod.Dir) ||
			!fs.ValidPath(archiveDir) || strings.ContainsAny(archiveDir, "\\:") {
			return nil, fmt.Errorf("incomplete or invalid Go module metadata for %q", mod.Path)
		}

		notices, err := moduleNoticeFiles(mod.Dir, archiveDir)
		if err != nil {
			return nil, fmt.Errorf("%s@%s: %w", mod.Path, mod.Version, err)
		}

		files = append(files, notices...)
	}

	if len(files) == 0 {
		return nil, errors.New("no Go module notices collected")
	}

	slices.SortFunc(files, func(a, b entry) int { return strings.Compare(a.name, b.name) })

	for i := 1; i < len(files); i++ {
		if files[i].name == files[i-1].name {
			return nil, fmt.Errorf("duplicate Go module notice: %s", files[i].name)
		}
	}

	return files, nil
}

func moduleNoticeFiles(dir, archiveDir string) ([]entry, error) {
	tree, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	var files []entry

	for _, file := range tree {
		name, _, _ := strings.Cut(strings.ToUpper(file.Name()), ".")
		switch name {
		case "LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "PATENTS":
		default:
			continue
		}

		item, err := readNotice(filepath.Join(dir, file.Name()), path.Join(archiveDir, file.Name()))
		if err != nil {
			return nil, err
		}

		files = append(files, item)
	}

	if len(files) == 0 {
		return nil, errors.New("no license or notice text found at the module root")
	}

	return files, nil
}

func readNotice(filename, name string) (entry, error) {
	info, err := os.Lstat(filename)
	if err != nil {
		return entry{}, err
	}

	if !info.Mode().IsRegular() || info.Size() == 0 {
		return entry{}, fmt.Errorf("empty or nonregular notice file: %s", name)
	}

	sum, err := digest(filename)
	if err != nil {
		return entry{}, err
	}

	return entry{path: filename, name: name, info: info, mode: archivedNoticeMode, sha256: sum}, nil
}
