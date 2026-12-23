//go:build !coreonly && cgo

package bundle_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/skarm/scout"
	"github.com/skarm/scout/report"
)

func TestPythonArchiveCandidates(t *testing.T) {
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	member, err := writer.Create("notes.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := member.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	var wrapped bytes.Buffer
	gzipWriter := gzip.NewWriter(&wrapped)
	tarWriter := tar.NewWriter(gzipWriter)
	if err := tarWriter.WriteHeader(&tar.Header{Name: "nested.txt", Mode: 0o600, Size: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := tarWriter.Write([]byte("X")); err != nil {
		t.Fatal(err)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	const script = `import zipfile, tarfile
zipfile.ZipFile(file="./demo.zip").extractall("out")
zipfile.ZipFile("../demo.zip")
zipfile.ZipFile("demo.zip",mode="w")
zipfile.ZipFile("demo.zip","r+")
tarfile.open("demo.zip")
tarfile.open("demo.tar.gz","r:gz")
tarfile.open("demo.tar.gz","r:")
tarfile.open("demo.tar.gz","rubbish")
`
	for name, content := range map[string][]byte{"run.py": []byte(script), "demo.zip": buf.Bytes(), "demo.tar.gz": wrapped.Bytes()} {
		if err := os.WriteFile(filepath.Join(root, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	scanner, err := scout.New(t.Context(), scout.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := scanner.Close(); err != nil {
			t.Error(err)
		}
	})
	run, err := scanner.Scan(t.Context(), scout.Path(root))
	if !errors.Is(err, scout.ErrIncomplete) {
		t.Fatalf("expected container scope limitation, got %v", err)
	}
	var matches []report.CapturedArchive
	for _, op := range run.Targets[0].Analysis.Coverage.Assessment.Python {
		matches = append(matches, op.ArchiveCandidates...)
	}
	if len(matches) != 2 || matches[0].Path != "demo.zip" || matches[0].SHA256 != fmt.Sprintf("%x", sha256.Sum256(buf.Bytes())) || matches[0].Members != 1 || matches[0].Extraction != report.OutcomeCompleted {
		t.Fatalf("archive candidates %+v", matches)
	}
	if matches[1].Path != "demo.tar.gz" || matches[1].SHA256 != fmt.Sprintf("%x", sha256.Sum256(wrapped.Bytes())) || matches[1].DecodedSHA256 == "" || matches[1].Members != 1 || matches[1].Extraction != report.OutcomeCompleted {
		t.Fatal(matches[1])
	}
}
