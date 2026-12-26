package external_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/skarm/scout/fetch"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/capture/external"
	"github.com/skarm/scout/internal/capture/ingest"
	"github.com/skarm/scout/report"
)

func TestExternalTraversalPreservesEmptyDirectoryLeaves(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "notes")
	}))
	defer server.Close()
	download := fetch.DefaultOptions()
	download.Enabled, download.AllowLoopback = true, true
	opts := external.Options{AllowedOrigins: []string{server.URL}, MaxDepth: 1, MaxRequests: 1, MaxBytes: 1024}
	limits := report.DefaultCaptureLimits()
	url := server.URL + "/note.txt"
	for _, tc := range []struct {
		name, reserved, content string
		populated               bool
	}{
		{"no references", ".scout-external", "notes", false},
		{"generated directory", ".scout-external", url, true},
		{"generated parent", ".scout-external/" + artifact.Hash([]byte(url)), url, true},
		{"unrelated sibling", ".scout-external/other", url, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, name := range []string{"docs/empty", tc.reserved} {
				if err := os.MkdirAll(filepath.Join(root, name), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(root, "README.md"), []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			snapshot, err := ingest.Read(t.Context(), root, limits)
			if err != nil || !snapshot.Complete() || len(snapshot.EmptyDirectories()) != 2 {
				t.Fatal(snapshot.Metadata(), err)
			}
			want := snapshot.EmptyDirectories()
			if tc.populated {
				want = []string{"docs/empty"}
			}
			got, closure, err := external.Expand(t.Context(), snapshot, opts, download, limits)
			if err != nil || !closure.Complete || !slices.Equal(got.EmptyDirectories(), want) {
				t.Fatalf("empty directories = %v, want %v, closure=%+v err=%v", got.EmptyDirectories(), want, closure, err)
			}
		})
	}
}

func TestExternalPublicationRequiresPortableNamespace(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "notes")
	}))
	defer server.Close()
	download := fetch.DefaultOptions()
	download.Enabled, download.AllowLoopback = true, true
	opts := external.Options{AllowedOrigins: []string{server.URL}, MaxDepth: 1, MaxRequests: 1, MaxBytes: 1024}
	for _, tc := range []struct{ local, remote string }{
		{"README.md", "NUL.txt"},
		{".scout-external", "notes.txt"},
		{".SCOUT-external/other", "notes.txt"},
	} {
		file := artifact.NewFile(tc.local, []byte(server.URL+"/"+tc.remote), false)
		input := artifact.New("directory", []artifact.File{file}, nil, nil, true)
		got, closure, err := external.Expand(t.Context(), input, opts, download, report.DefaultCaptureLimits())
		if err != nil || got.Complete() || closure.Complete || len(got.Files()) != 1 || got.Files()[0] != file ||
			len(closure.References) != 1 || closure.References[0].Status != "namespace_conflict" || closure.References[0].Path != "" {
			t.Errorf("%s/%s: inventory=%+v closure=%+v err=%v", tc.local, tc.remote, got.Metadata(), closure, err)
		}
	}
}

func TestExternalTraversalSharesDirectoryEntryBudget(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, "notes")
	}))
	defer server.Close()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "docs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "README.md"), []byte(server.URL+"/note.txt"), 0o600); err != nil {
		t.Fatal(err)
	}
	download := fetch.DefaultOptions()
	download.Enabled, download.AllowLoopback = true, true
	opts := external.Options{AllowedOrigins: []string{server.URL}, MaxDepth: 1, MaxRequests: 1, MaxBytes: 1024}
	for _, tc := range []struct {
		entries  int
		requests int32
		status   string
	}{
		{2, 0, "limit"},
		{3, 1, report.CaptureCaptured},
	} {
		requests.Store(0)
		limits := report.DefaultCaptureLimits()
		limits.MaxFiles, limits.MaxEntries = 2, tc.entries
		snapshot, err := ingest.Read(t.Context(), root, limits)
		if err != nil || !snapshot.Complete() {
			t.Fatal(snapshot.Metadata(), err)
		}
		got, closure, err := external.Expand(t.Context(), snapshot, opts, download, limits)
		if err != nil || requests.Load() != tc.requests || got.Complete() != (tc.requests == 1) || closure.Complete != got.Complete() ||
			len(closure.References) != 1 || closure.References[0].Status != tc.status || len(got.Files()) != 1+int(tc.requests) ||
			got.EntriesVisited() != tc.entries {
			t.Fatalf("entries=%d requests=%d closure=%+v inventory=%+v err=%v", tc.entries, requests.Load(), closure, got.Metadata(), err)
		}
	}
}
