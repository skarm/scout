package ingest_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/capture/archiveutil"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/capture/extract"
	"github.com/skarm/scout/internal/capture/ingest"
	"github.com/skarm/scout/report"
)

func TestZIPValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		members []member
		ok      bool
	}{
		{name: "normal", members: []member{{name: "SKILL.md", content: "safe"}}, ok: true},
		{name: "unicode", members: []member{{name: "данные.md", content: "данные"}}, ok: true},
		{name: "traversal", members: []member{{name: "../escape", content: "bad"}}, ok: false},
		{name: "backslash", members: []member{{name: `a\b`, content: "bad"}}, ok: false},
		{name: "absolute", members: []member{{name: "/a", content: "bad"}}, ok: false},
		{name: "duplicate", members: []member{{name: "a"}, {name: "a"}}, ok: false},
		{name: "case-collision", members: []member{{name: "A"}, {name: "a"}}, ok: false},
		{name: "unicode-fold", members: []member{{name: "K.txt"}, {name: "K.txt"}}, ok: false},
		{name: "prefix-conflict", members: []member{{name: "a"}, {name: "a/b"}}, ok: false},
		{name: "implicit-dir-case", members: []member{{name: "A/x"}, {name: "a/y"}}, ok: false},
		{
			name:    "link",
			members: []member{{name: "link", content: "/etc/passwd", mode: os.ModeSymlink | 0o777}},
			ok:      false,
		},
		{name: "device", members: []member{{name: "device", mode: os.ModeDevice | 0o600}}, ok: false},
		{
			name: "directory",
			members: []member{{name: "a/", mode: os.ModeDir | 0o755}, {
				name:    "a/SKILL.md",
				content: "ok",
			}},
			ok: true,
		},
		{name: "reserved", members: []member{{name: "CON"}}, ok: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := openZIP(context.Background(), makeZIP(t, tc.members...), report.DefaultCaptureLimits())
			if (err == nil) != tc.ok {
				t.Fatalf("ok=%v: %v", tc.ok, err)
			}
			if tc.ok && (s == nil || len(s.File) == 0) {
				t.Fatal("incomplete valid ZIP")
			}
		})
	}
}

func TestZIPLimitsAndCorruption(t *testing.T) {
	t.Run("file-budget", func(t *testing.T) {
		l := report.DefaultExtractionLimits()
		l.MaxObjectBytes = 4
		data := makeZIP(t, member{name: "a", content: "12345"})
		r, err := extract.Expand(context.Background(), []artifact.File{artifact.NewFile("x.zip", data, false)}, l)
		if err != nil || len(r.Files) != 0 || len(r.Report.Skipped) != 1 || r.Report.Skipped[0].Reason != "object_byte_limit" {
			t.Fatalf("bad result: %v %+v", err, r.Report)
		}
	})
	t.Run("inventory-budget", func(t *testing.T) {
		l := report.DefaultCaptureLimits()
		l.MaxEntries = 1
		l.MaxFiles = 1
		_, err := openZIP(context.Background(), makeZIP(t, member{name: "a"}, member{name: "b"}), l)
		if err == nil {
			t.Fatal("entry cap ignored")
		}
	})
	t.Run("local-name-mismatch", func(t *testing.T) {
		data := makeZIP(t, member{name: "a", content: "hello"})
		data[30] = 'b'
		if _, err := openZIP(context.Background(), data, report.DefaultCaptureLimits()); err == nil {
			t.Fatal("mismatched names accepted")
		}
	})
	t.Run("checksum", func(t *testing.T) {
		data := makeZIP(t, member{name: "a", content: "hello"})
		central := bytes.Index(data, []byte{'P', 'K', 1, 2})
		data[central+16] ^= 0xff
		if _, err := openZIP(context.Background(), data, report.DefaultCaptureLimits()); err == nil {
			t.Fatal("bad checksum accepted")
		}
	})
	t.Run("zip64", func(t *testing.T) {
		data := makeZIP(t, member{name: "a"})
		binary.LittleEndian.PutUint16(data[len(data)-12:len(data)-10], 0xffff)
		if _, err := openZIP(context.Background(), data, report.DefaultCaptureLimits()); err == nil {
			t.Fatal("zip64 marker accepted")
		}
	})
	t.Run("empty", func(t *testing.T) {
		reader, err := openZIP(context.Background(), makeZIP(t), report.DefaultCaptureLimits())
		if err != nil || len(reader.File) != 0 {
			t.Fatalf("empty ZIP envelope: %v", err)
		}
	})
	t.Run("cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := openZIP(ctx, makeZIP(t, member{name: "a"}), report.DefaultCaptureLimits())
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("%v", err)
		}
	})
	for n := range 22 {
		if _, err := openZIP(context.Background(), make([]byte, n), report.DefaultCaptureLimits()); err == nil {
			t.Fatal("short header accepted")
		}
	}
}

func TestDirectoryLinks(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("HOST_SECRET_SENTINEL"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link.md")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "SKILL.md"), []byte("benign"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := ingest.Read(context.Background(), root, report.DefaultCaptureLimits())
	if err != nil {
		t.Fatal(err)
	}
	if s.Complete() {
		t.Fatal("link omission marked complete")
	}
	for _, f := range s.Files() {
		if strings.Contains(f.Content(), "HOST_SECRET") {
			t.Fatal("host content escaped")
		}
	}
	if _, err := ingest.Read(context.Background(), filepath.Join(root, "link.md"), report.DefaultCaptureLimits()); err == nil {
		t.Fatal("selected link allowed")
	}
}

func TestDirectoryLimits(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a.md", "b.md", "c.md"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("hello"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*report.CaptureLimits)
	}{
		{name: "entries", change: func(l *report.CaptureLimits) { l.MaxEntries = 2; l.MaxFiles = 2 }},
		{name: "files", change: func(l *report.CaptureLimits) { l.MaxFiles = 1 }},
		{name: "bytes", change: func(l *report.CaptureLimits) { l.MaxFileBytes = 5; l.MaxTotalBytes = 5 }},
		{name: "file-size", change: func(l *report.CaptureLimits) { l.MaxFileBytes = 4 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := report.DefaultCaptureLimits()
			tc.change(&l)
			s, err := ingest.Read(context.Background(), root, l)
			if err != nil {
				t.Fatal(err)
			}
			if s.Complete() {
				t.Fatal("budget silently ignored")
			}
		})
	}
}

func TestCaptureRetainsEmptyFileAtExactByteBudget(t *testing.T) {
	const payload = "hello"

	limits := report.DefaultCaptureLimits()
	limits.MaxFileBytes = int64(len(payload))
	limits.MaxTotalBytes = int64(len(payload))

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "z.empty"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	tree := makeZIPWithMethod(t, zip.Store, member{name: "a.txt", content: payload}, member{name: "z.empty"})
	for _, tc := range []struct {
		name string
		read func(context.Context) (artifact.Snapshot, error)
	}{
		{name: "directory", read: func(ctx context.Context) (artifact.Snapshot, error) {
			return ingest.Read(ctx, root, limits)
		}},
		{name: "git-tree", read: func(ctx context.Context) (artifact.Snapshot, error) {
			return ingest.ReadGitTree(ctx, tree, limits)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot, err := tc.read(t.Context())
			files := snapshot.Files()
			if err != nil || !snapshot.Complete() || len(files) != 2 || files[0].Content() != payload ||
				files[1].Metadata().Path != "z.empty" || files[1].Content() != "" ||
				files[1].Metadata().SHA256 != artifact.Hash(nil) {
				t.Fatalf("expected complete capture including the empty file: %+v, %v", snapshot.Metadata(), err)
			}
		})
	}
}

func FuzzZIPNoPanic(f *testing.F) {
	f.Add([]byte("PK"))
	f.Add(makeZIP(f, member{name: "SKILL.md", content: "hello"}))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4096 {
			t.Skip()
		}
		l := report.DefaultCaptureLimits()
		l.MaxArchiveBytes = 4096
		l.MaxEntries = 16
		l.MaxFiles = 16
		l.MaxFileBytes = 1024
		l.MaxTotalBytes = 4096
		_, _ = openZIP(context.Background(), b, l)
	})
}

func TestSelectedArchiveCannotBypassArchiveByteBudget(t *testing.T) {
	data := makeZIP(t, member{name: "README.txt", content: "plain text"})
	limits := report.DefaultCaptureLimits()
	limits.MaxArchiveBytes = 16
	limits.MaxFileBytes = 1024
	for _, name := range []string{"bundle.zip", "bundle.tar", "bundle.gz", "bundle.whl", "disguised.txt"} {
		t.Run(name, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(target, data, 0o600); err != nil {
				t.Fatal(err)
			}
			snapshot, err := ingest.Read(context.Background(), target, limits)
			if len(snapshot.Files()) != 0 || snapshot.Complete() {
				t.Fatalf("archive larger than MaxArchiveBytes captured: files=%d complete=%t err=%v", len(snapshot.Files()), snapshot.Complete(), err)
			}
		})
	}
	target := filepath.Join(t.TempDir(), "ordinary.txt")
	plain := strings.Repeat("x", 64)
	if err := os.WriteFile(target, []byte(plain), 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot, err := ingest.Read(context.Background(), target, limits)
	if err != nil || !snapshot.Complete() || len(snapshot.Files()) != 1 || snapshot.Files()[0].Content() != plain {
		t.Fatalf("archive budget incorrectly applied to plain text: %+v %v", snapshot, err)
	}
}

func TestExtensionlessZipappHonorsArchiveByteBudget(t *testing.T) {
	data := append([]byte("#!/usr/bin/env python3\n"), makeZIP(t, member{name: "__main__.py", content: "print('hello')\n"})...)
	target := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(target, data, 0o600); err != nil {
		t.Fatal(err)
	}
	limits := report.DefaultCaptureLimits()
	limits.MaxArchiveBytes = 32
	limits.MaxFileBytes = 1024
	snapshot, err := ingest.Read(t.Context(), target, limits)
	if len(snapshot.Files()) != 0 || snapshot.Complete() {
		t.Fatalf("zipapp exceeded the archive cap: files=%d complete=%t err=%v", len(snapshot.Files()), snapshot.Complete(), err)
	}
}

type member struct {
	name, content string
	mode          os.FileMode
}

func makeZIP(t testing.TB, members ...member) []byte {
	t.Helper()
	return makeZIPWithMethod(t, zip.Deflate, members...)
}

func makeZIPWithMethod(t testing.TB, method uint16, members ...member) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, m := range members {
		h := &zip.FileHeader{Name: m.name, Method: method}
		if m.mode != 0 {
			h.SetMode(m.mode)
		}
		f, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write([]byte(m.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestGitTreeFailurePreservesPartialInventory(t *testing.T) {
	tree := makeZIPWithMethod(t, zip.Store, member{name: "a.txt", content: "first"}, member{name: "dir/", mode: os.ModeDir | 0o755})
	snapshot, err := ingest.ReadGitTree(t.Context(), tree, report.DefaultCaptureLimits())
	files := snapshot.Files()
	if err == nil || snapshot.Complete() || snapshot.Metadata().InventoryComplete || len(files) != 1 || files[0].Content() != "first" {
		t.Fatalf("partial Git capture: %+v, %v", snapshot.Metadata(), err)
	}
}

func TestGitTreeUsesRepositoryPathsAndFileBudgets(t *testing.T) {
	tree := makeZIPWithMethod(t, zip.Store,
		member{name: "skills/demo/SKILL.md", content: "instructions"},
		member{name: "skills/demo/script.sh", content: "echo hi", mode: 0o755},
	)
	limits := report.DefaultCaptureLimits()
	snapshot, err := ingest.ReadGitTree(t.Context(), tree, limits)
	if err != nil || !snapshot.Complete() {
		t.Fatalf("Git tree did not capture completely: %v", err)
	}
	files := snapshot.Files()
	if len(files) != 2 || files[0].Metadata().Path != "skills/demo/SKILL.md" || files[0].Content() != "instructions" || !files[1].Metadata().Executable {
		t.Fatalf("incorrect Git tree inventory: %+v", snapshot.Metadata())
	}

	limits.MaxFileBytes = 8
	snapshot, err = ingest.ReadGitTree(t.Context(), tree, limits)
	metadata := snapshot.Metadata()
	if err != nil || snapshot.Complete() || len(metadata.Files) != 2 || metadata.Files[0].Reason != "file_size_limit" || len(snapshot.Files()) != 1 {
		t.Fatalf("Git tree ignored the file-size budget: %+v, %v", metadata, err)
	}
}

func openZIP(ctx context.Context, data []byte, limits report.CaptureLimits) (*zip.Reader, error) {
	return archiveutil.OpenZIP(ctx, data, limits.MaxEntries, limits.MaxPathBytes, limits.MaxDepth)
}

func TestDirectoryArchivesHonorArchiveByteBudget(t *testing.T) {
	data := makeZIP(t, member{name: "README.txt", content: "plain text"})
	plain := strings.Repeat("x", 64)
	for _, name := range []string{"bundle.zip", "bundle.tar", "bundle.gz", "bundle.whl", "disguised.txt"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "ordinary.txt"), []byte(plain), 0o600); err != nil {
				t.Fatal(err)
			}
			limits := report.DefaultCaptureLimits()
			limits.MaxArchiveBytes = 16
			limits.MaxFileBytes = 1024
			snapshot, err := ingest.Read(t.Context(), dir, limits)
			if err != nil {
				t.Fatal(err)
			}
			files := snapshot.Files()
			if snapshot.Complete() || len(files) != 1 || files[0].Metadata().Path != "ordinary.txt" || files[0].Content() != plain {
				t.Fatalf("archive budget bypass or ordinary file lost: %+v", snapshot.Metadata())
			}
			found := false
			for _, file := range snapshot.Metadata().Files {
				if file.Path == name && file.Status == "skipped" && file.Reason == "archive_size_limit" && file.Size == int64(len(data)) {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing skipped archive inventory: %+v", snapshot.Metadata().Files)
			}
		})
	}
}
