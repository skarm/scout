package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReleaseArchives(t *testing.T) {
	candidates, output := fixture(t)
	for _, platform := range targets() {
		for _, name := range []string{"LICENSE", "NOTICE", "licenses/parser/LICENSE", "notices/module/LICENSE", "README.md"} {
			writeFixture(t, filepath.Join(candidates, "native-candidate-"+platform.name, filepath.FromSlash(name)), "extra metadata")
		}
	}

	if err := packageTestRelease(t, "v1.2.3", candidates, output, false); err != nil {
		t.Fatal(err)
	}

	files, err := os.ReadDir(output)
	if err != nil || len(files) != 4 {
		t.Fatal("expected three archives and SHA256SUMS", files, err)
	}

	checksums, err := os.ReadFile(filepath.Join(output, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(string(checksums)), "\n")
	if len(lines) != 3 {
		t.Fatal("missing archive checksum", string(checksums))
	}

	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatal("invalid checksum row", line)
		}

		data, err := os.ReadFile(filepath.Join(output, fields[1]))
		if err != nil {
			t.Fatal(err)
		}

		hash := sha256.Sum256(data)
		if fields[0] != hex.EncodeToString(hash[:]) {
			t.Fatal("archive checksum differs", fields[1])
		}
	}

	for _, label := range []string{"macos-arm64", "linux-amd64"} {
		checkTar(t, filepath.Join(output, "scout-v1.2.3-"+label+".tar.gz"))
	}

	checkZIP(t, filepath.Join(output, "scout-v1.2.3-windows-amd64.zip"))
}

func TestCandidatesNeedOnlyBinaryAndChecksum(t *testing.T) {
	candidates, output := fixture(t)
	if err := packageTestRelease(t, "v1.2.3", candidates, output, false); err != nil {
		t.Fatal(err)
	}
}

func TestModuleNoticesRejectIncompleteInventory(t *testing.T) {
	dir := t.TempDir()
	mod, err := json.Marshal(map[string]string{
		"Path": "example.com/module", "Version": "v1.0.0", "Dir": dir, "Sum": "h1:fixture",
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := moduleNotices(strings.NewReader(string(mod))); err == nil {
		t.Fatal("module accepted without a notice file")
	}

	writeFixture(t, filepath.Join(dir, "LICENSE"), "module license")
	for _, invalid := range []string{"", string(mod) + "\n" + string(mod)} {
		if _, err := moduleNotices(strings.NewReader(invalid)); err == nil {
			t.Fatal("empty or duplicate module inventory accepted")
		}
	}
}

func TestPackageAvailablePlatforms(t *testing.T) {
	candidates, output := fixture(t)
	if err := os.RemoveAll(filepath.Join(candidates, "native-candidate-windows-amd64")); err != nil {
		t.Fatal(err)
	}

	if err := packageTestRelease(t, "v1.2.3", candidates, output, false); err == nil {
		t.Fatal("full release accepted a missing platform")
	}
	if err := packageTestRelease(t, "v1.2.3", candidates, output, true); err != nil {
		t.Fatal(err)
	}

	files, err := os.ReadDir(output)
	if err != nil || len(files) != 3 {
		t.Fatal("expected two archives and SHA256SUMS", files, err)
	}

	var wantChecksums strings.Builder
	for _, name := range []string{"scout-v1.2.3-macos-arm64.tar.gz", "scout-v1.2.3-linux-amd64.tar.gz"} {
		path := filepath.Join(output, name)
		checkTar(t, path)
		sum, err := digest(path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = wantChecksums.WriteString(sum + "  " + name + "\n")
	}
	checksums, err := os.ReadFile(filepath.Join(output, "SHA256SUMS"))
	if err != nil || string(checksums) != wantChecksums.String() {
		t.Fatal("unexpected partial archive checksums", string(checksums), err)
	}
}

func TestPartialPackagingRequiresVerifiedCandidates(t *testing.T) {
	candidates, output := fixture(t)
	binary := filepath.Join(candidates, "native-candidate-windows-amd64", "scout.exe")
	if err := os.Remove(binary); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{candidates, t.TempDir()} {
		if err := packageTestRelease(t, "v1.2.3", path, output, true); err == nil {
			t.Fatal("partial packaging accepted incomplete or empty candidates", path)
		}
		if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid candidates created output", err)
		}
	}
}

func TestReleaseArchivesIgnoreCandidateTimestamps(t *testing.T) {
	candidates, first := fixture(t)
	second := filepath.Join(filepath.Dir(first), "retry")
	for i, output := range []string{first, second} {
		modified := time.Date(2025+i, time.January, 1, 12, 0, 0, 0, time.UTC)
		for _, platform := range targets() {
			path := filepath.Join(candidates, "native-candidate-"+platform.name, platform.binary)
			if err := os.Chtimes(path, modified, modified); err != nil {
				t.Fatal(err)
			}
		}
		if err := packageTestRelease(t, "v1.2.3", candidates, output, false); err != nil {
			t.Fatal(err)
		}
	}

	for _, entry := range []string{"scout-v1.2.3-macos-arm64.tar.gz", "scout-v1.2.3-linux-amd64.tar.gz", "scout-v1.2.3-windows-amd64.zip", "SHA256SUMS"} {
		before, err := digest(filepath.Join(first, entry))
		if err != nil {
			t.Fatal(err)
		}
		after, err := digest(filepath.Join(second, entry))
		if err != nil {
			t.Fatal(err)
		}
		if before != after {
			t.Errorf("identical candidate bytes produced different %s", entry)
		}
	}
}

func TestArchiveRejectsCandidateChangedAfterVerification(t *testing.T) {
	for _, tc := range []struct {
		platform target
		write    func(string, []entry) error
	}{
		{platform: targets()[0], write: writeTar},
		{platform: targets()[2], write: writeZIP},
	} {
		t.Run(tc.platform.name, func(t *testing.T) {
			candidates, _ := fixture(t)
			root := filepath.Join(candidates, "native-candidate-"+tc.platform.name)
			files, err := candidateFiles(root, tc.platform.binary)
			if err != nil {
				t.Fatal(err)
			}

			// Keep the file name and size unchanged.
			writeFixture(t, filepath.Join(root, tc.platform.binary), "altered-binary")
			archive := filepath.Join(t.TempDir(), "candidate"+tc.platform.extension)
			if err = tc.write(archive, files); err == nil {
				t.Fatal("archive accepted bytes that differed from the verified candidate")
			}
		})
	}
}

func TestInvalidCandidatesLeaveNoOutput(t *testing.T) {
	for _, scenario := range []string{"tampered binary", "missing platform", "symlink"} {
		t.Run(scenario, func(t *testing.T) {
			candidates, output := fixture(t)
			path := filepath.Join(candidates, "native-candidate-windows-amd64", "scout.exe")

			switch scenario {
			case "tampered binary":
				writeFixture(t, path, "changed binary")
			case "missing platform":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				target := filepath.Join(t.TempDir(), "original-binary")
				writeFixture(t, target, "checked-binary")
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Skip("symlinks unavailable", err)
				}
			}

			if err := packageTestRelease(t, "v1.2.3", candidates, output, false); err == nil {
				t.Fatal("invalid candidate was packaged")
			}

			if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("invalid input left partial release assets", err)
			}
		})
	}
}

func TestVersionAndOutputAdmission(t *testing.T) {
	candidates, output := fixture(t)
	for _, version := range []string{"", "../outside", "-flag", "v1/2", strings.Repeat("a", 129)} {
		if err := packageTestRelease(t, version, candidates, output, false); err == nil {
			t.Fatal("invalid version accepted", version)
		}
	}

	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid version created output", err)
	}

	marker := filepath.Join(output, "existing-file")
	writeFixture(t, marker, "preserve")

	if err := packageTestRelease(t, "abc123", candidates, output, false); !errors.Is(err, os.ErrExist) {
		t.Fatal("existing output was not refused", err)
	}

	data, err := os.ReadFile(marker)
	if err != nil || string(data) != "preserve" {
		t.Fatal("existing output changed", err)
	}
}

func fixture(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	candidates := filepath.Join(root, "candidates")
	hash := sha256.Sum256([]byte("checked-binary"))

	for _, platform := range targets() {
		directory := filepath.Join(candidates, "native-candidate-"+platform.name)
		writeFixture(t, filepath.Join(directory, platform.binary), "checked-binary")
		writeFixture(t, filepath.Join(directory, "scout.sha256"), hex.EncodeToString(hash[:])+"  "+platform.binary+"\n")
	}

	return candidates, filepath.Join(root, "release")
}

func writeFixture(t *testing.T, path, contents string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}

func checkTar(t *testing.T, path string) {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()

	compressed, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := compressed.Close(); err != nil {
			t.Error(err)
		}
	}()

	archive := tar.NewReader(compressed)
	for i, want := range archiveContents("scout") {
		header, err := archive.Next()
		if err != nil || header.Name != want.name || header.Typeflag != tar.TypeReg || header.Mode != want.mode {
			t.Fatalf("tar entry %d: wanted %s with mode %o, got %v (%v)", i, want.name, want.mode, header, err)
		}

		data, err := io.ReadAll(archive)
		if err != nil || string(data) != want.contents {
			t.Fatal("tar contents changed", header.Name, err)
		}
	}

	if header, err := archive.Next(); !errors.Is(err, io.EOF) {
		t.Fatal("archive contains an extra entry", header, err)
	}
}

func checkZIP(t *testing.T, path string) {
	t.Helper()
	archive, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := archive.Close(); err != nil {
			t.Error(err)
		}
	}()

	want := archiveContents("scout.exe")
	if len(archive.File) != len(want) {
		t.Fatal("unexpected ZIP entry count", len(archive.File))
	}

	for i, file := range archive.File {
		if file.Name != want[i].name || int64(file.Mode().Perm()) != want[i].mode || !file.Mode().IsRegular() {
			t.Fatalf("ZIP entry %d: wanted %s with mode %o, got %s (%v)", i, want[i].name, want[i].mode, file.Name, file.Mode())
		}

		reader, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}

		data, err := io.ReadAll(reader)
		closeErr := reader.Close()
		if err != nil || closeErr != nil || string(data) != want[i].contents {
			t.Fatal("ZIP contents changed", file.Name, err, closeErr)
		}
	}
}

func archiveContents(binary string) []struct {
	name, contents string
	mode           int64
} {
	return []struct {
		name, contents string
		mode           int64
	}{
		{binary, "checked-binary", 0o755},
		{"LICENSE", "project license", 0o644},
		{"NOTICE", "project notice", 0o644},
		{"licenses/parser.txt", "bundled parser license", 0o644},
		{"licenses/go-modules/example.com/module@v1.0.0/LICENSE", "module license", 0o644},
		{"licenses/go-modules/example.com/module@v1.0.0/PATENTS", "module patent text", 0o644},
	}
}

func packageTestRelease(t *testing.T, version, candidates, output string, allowMissing bool) error {
	t.Helper()
	root := t.TempDir()
	for _, item := range archiveContents("scout")[1:4] {
		writeFixture(t, filepath.Join(root, filepath.FromSlash(item.name)), item.contents)
	}

	project, err := projectNotices(root)
	if err != nil {
		t.Fatal(err)
	}

	modDir := t.TempDir()
	writeFixture(t, filepath.Join(modDir, "LICENSE"), "module license")
	writeFixture(t, filepath.Join(modDir, "PATENTS"), "module patent text")
	writeFixture(t, filepath.Join(modDir, "README.md"), "not a notice")
	metadata, err := json.Marshal(map[string]string{
		"Path": "example.com/module", "Version": "v1.0.0", "Dir": modDir, "Sum": "h1:fixture",
	})
	if err != nil {
		t.Fatal(err)
	}

	modules, err := moduleNotices(strings.NewReader(string(metadata)))
	if err != nil {
		t.Fatal(err)
	}

	return packageRelease(version, candidates, output, allowMissing, append(project, modules...))
}
