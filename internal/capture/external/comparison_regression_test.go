package external_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/skarm/scout/fetch"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/capture/external"
	"github.com/skarm/scout/report"
)

func TestRegressionExternal(t *testing.T) {
	var count atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.URL.Path == "/missing.txt" {
			w.WriteHeader(404)
			return
		}
		if r.URL.Path == "/short.txt" {
			w.Header().Set("Content-Length", "4")
			fmt.Fprint(w, "ab")
			return
		}
		fmt.Fprint(w, "abcd")
	}))
	defer srv.Close()
	download := fetch.DefaultOptions()
	download.Enabled, download.AllowLoopback = true, true
	for _, tc := range []struct {
		first  string
		budget int64
		want   string
	}{
		{"missing", 4, report.CaptureCaptured},
		{"missing", 4 << 20, report.CaptureCaptured},
		{"short", 6, report.CaptureCaptured},
		{"short", 5, report.OutcomeFailed},
	} {
		root := artifact.NewFile("README.md", []byte(srv.URL+"/"+tc.first+".txt\n"+srv.URL+"/fine.txt\n"), false)
		maxBytes := tc.budget
		count.Store(0)
		snap := artifact.New("directory", []artifact.File{root}, nil, nil, true)
		opts := external.Options{AllowedOrigins: []string{srv.URL}, MaxDepth: 1, MaxRequests: 2, MaxBytes: maxBytes}
		_, cl, err := external.Expand(t.Context(), snap, opts, download, report.DefaultCaptureLimits())
		if err != nil {
			t.Fatal(err)
		}
		if len(cl.References) != 2 {
			t.Fatal("expected two references")
		}
		if count.Load() != 2 || cl.References[0].Status != report.OutcomeFailed || cl.References[1].Status != tc.want || cl.Complete {
			t.Errorf("budget=%d, requests=%d statuses=%q/%q complete=%t", maxBytes, count.Load(), cl.References[0].Status, cl.References[1].Status, cl.Complete)
		}
	}
}
