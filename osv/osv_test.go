//nolint:testpackage // Exercises private response parsing and cache limits.
package osv

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/scout/report"
)

func TestOSVPaginationDedupAndUnresolved(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var req struct {
			Queries []struct {
				Version string `json:"version"`
				Page    string `json:"page_token"`
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		if e := json.NewDecoder(r.Body).Decode(&req); e != nil {
			t.Error(e)
		}
		if len(req.Queries) != 1 || req.Queries[0].Version != "1.2.3" || req.Queries[0].Package.Name != "sample" {
			t.Errorf("unexpected query %+v", req)
		}
		w.Header().Set("Content-Type", "application/json")
		if calls == 1 {
			if _, err := w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-first"}],"next_page_token":"p2"}]}`)); err != nil {
				t.Error(err)
			}
		} else {
			if req.Queries[0].Page != "p2" {
				t.Error("missing page token")
			}
			if _, err := w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-second"}]}]}`)); err != nil {
				t.Error(err)
			}
		}
	}))
	defer server.Close()
	o := DefaultOptions()
	o.Enabled = true
	o.AllowNetwork = true
	o.AllowLoopback = true
	o.Endpoint = server.URL
	o.Timeout = time.Second
	r, e := Check(context.Background(), dependencies(), o, time.Now())
	if e != nil || calls != 2 || len(r.Matches) != 2 || len(r.Queries) != 3 || r.Completeness != report.Partial {
		t.Fatalf("%+v %v calls%d", r, e, calls)
	}
	for _, m := range r.Matches {
		if len(m.DependencyIDs) != 2 {
			t.Fatalf("occurrences lost %+v", m)
		}
	}
	if r.Queries[2].Status != "unresolved_version" {
		t.Fatal(r.Queries[2])
	}
}

func TestMalformedAndUnavailableAreNotClean(t *testing.T) {
	for _, body := range []string{`{"error":"unavailable","results":[{}]}`, `{"ERROR":"unavailable","results":[{}]}`, `{"results":[]}`, `{"results":[{"vulns":null}]}`, `{"results":[{"vulns":[{"id":"bad\nsecret"}]}]}`, `{"results":[{}],"results":[{}]}`} {
		t.Run(body, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if _, err := w.Write([]byte(body)); err != nil {
					t.Error(err)
				}
			}))
			defer srv.Close()
			o := DefaultOptions()
			o.Enabled = true
			o.AllowNetwork = true
			o.AllowLoopback = true
			o.Endpoint = srv.URL
			deps := dependencies()
			deps.Declarations = deps.Declarations[:1]
			r, e := Check(context.Background(), deps, o, time.Now())
			if e != nil {
				t.Fatal(e)
			}
			if r.Completeness == report.Complete || r.Queries[0].Status == "completed" {
				t.Fatalf("false clean %+v", r)
			}
		})
	}
}

func TestOfflineCacheFreshnessAndExactKey(t *testing.T) {
	now := time.Now().UTC()
	for _, age := range []time.Duration{time.Hour, 10 * 24 * time.Hour} {
		c := Cache{
			Version:   1,
			QueriedAt: now.Add(-age),
			Records: []Record{{
				Ecosystem:       "npm",
				Name:            "sample",
				Version:         "1.2.3",
				Vulnerabilities: []ID{{ID: "GHSA-test"}},
			}},
		}
		b, _ := json.Marshal(c)
		o := DefaultOptions()
		o.Enabled = true
		o.Offline = b
		r, e := Check(context.Background(), dependencies(), o, now)
		if e != nil {
			t.Fatal(e)
		}
		if (len(r.Matches) > 0) != (age < 7*24*time.Hour) {
			t.Fatalf("age%v %+v", age, r)
		}
	}
	o := DefaultOptions()
	o.Enabled = true
	if err := o.Validate(); err != nil || o.AllowNetwork {
		t.Fatalf("bundled-only mode must work without network permission: %v", err)
	}
}

func TestPrecancelledCheckDoesNotConsumeOfflineCache(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	at := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	dep := cachedDependency()
	for _, version := range []int{1, 2} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			cache := Cache{Version: version, QueriedAt: at, Records: []Record{{
				Ecosystem: dep.Ecosystem, Name: dep.Module, Version: dep.DeclaredVersion, Vulnerabilities: []ID{},
			}}}
			data, err := json.Marshal(cache)
			if err != nil {
				t.Fatal(err)
			}
			o := DefaultOptions()
			o.Enabled, o.Offline = true, data
			result, err := Check(ctx, report.DependencyReport{Declarations: []report.Dependency{dep}}, o, at)
			if err != nil || result.Completeness != report.Partial || len(result.Queries) != 1 || result.Queries[0].Status != report.OutcomeCancelled {
				t.Fatalf("canceled check returned an outcome other than partial cancellation: error=%v report=%+v", err, result)
			}
			exported, err := Export(result)
			if err != nil || len(exported.Records) != 0 {
				t.Fatalf("canceled query became an exported cache record: records=%v error=%v", exported.Records, err)
			}
		})
	}
}

func TestPositiveFirstPageSurvivesPageFailure(t *testing.T) {
	n := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if n == 1 {
			if _, err := w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-retained"}],"next_page_token":"second"}]}`)); err != nil {
				t.Error(err)
			}
		} else {
			w.WriteHeader(503)
		}
	}))
	defer s.Close()
	o := DefaultOptions()
	o.Enabled = true
	o.AllowNetwork = true
	o.AllowLoopback = true
	o.Endpoint = s.URL
	d := dependencies()
	d.Declarations = d.Declarations[:1]
	r, e := Check(context.Background(), d, o, time.Now())
	if e != nil || len(r.Matches) != 1 || r.Completeness != report.Partial {
		t.Fatalf("%+v %v", r, e)
	}
}

func TestCallerCancellationDuringOSVRequest(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cache bool
	}{
		{name: "online"},
		{name: "online with fresh fallback", cache: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls atomic.Int32
			release := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-retained"}],"next_page_token":"second"}]}`))
					return
				}
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error(err)
					return
				}
				cancel()
				select {
				case <-r.Context().Done():
				case <-release:
				}
			}))
			defer server.Close()
			defer close(release)

			now := time.Now().UTC()
			o := DefaultOptions()
			o.Enabled, o.AllowNetwork, o.AllowLoopback, o.Endpoint = true, true, true, server.URL
			if tc.cache {
				o.Offline, _ = json.Marshal(Cache{
					Version:   1,
					QueriedAt: now.Add(-time.Hour),
					Records: []Record{{
						Ecosystem:       "npm",
						Name:            "sample",
						Version:         "1.2.3",
						Vulnerabilities: []ID{{ID: "GHSA-fallback"}},
					}},
				})
			}
			deps := dependencies()
			deps.Declarations = deps.Declarations[:1]
			got, err := Check(ctx, deps, o, now)
			if err != nil || calls.Load() != 2 || len(got.Queries) != 1 || got.Queries[0].Status != report.OutcomeCancelled || got.Completeness != report.Partial {
				t.Fatalf("error=%v, calls=%d, completeness=%s, queries=%+v", err, calls.Load(), got.Completeness, got.Queries)
			}
			if len(got.Matches) != 1 || got.Matches[0].ID != "GHSA-retained" {
				t.Fatalf("expected only advisory from completed first page, got %+v", got.Matches)
			}
		})
	}
}

func TestParsedManifestInventoryCanCompleteVulnerabilityCheck(t *testing.T) {
	now := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	cached := Cache{
		Version:   1,
		QueriedAt: now,
		Records: []Record{{
			Ecosystem:       "npm",
			Name:            "sample",
			Version:         "1.2.3",
			Vulnerabilities: []ID{},
		}},
	}
	raw, _ := json.Marshal(cached)
	o := DefaultOptions()
	o.Enabled = true
	o.Offline = raw
	deps := dependencies()
	deps.Declarations = deps.Declarations[:1]
	deps.Manifests[0].Status = "parsed_limited"
	r, err := Check(context.Background(), deps, o, now)
	if err != nil || r.Completeness != report.Complete || len(r.Queries) != 1 || r.Queries[0].Status != "cached" {
		t.Fatal(err, r)
	}
}

func TestExportPreservesCompletedCoordinatesAndFirstAdvisoryAssociation(t *testing.T) {
	analysis := report.VulnerabilityReport{QueriedAt: "2026-10-28T00:00:00Z", Queries: []report.VulnerabilityQuery{
		{DependencyID: "d1", Ecosystem: "npm", Name: "sample", Version: "1.2.3", Status: "completed"},
		{DependencyID: "d2", Ecosystem: "npm", Name: "sample", Version: "1.2.3", Status: "completed"},
		{DependencyID: "d3", Ecosystem: "PyPI", Name: "other", Version: "2", Status: "cached"},
		{DependencyID: "d4", Ecosystem: "PyPI", Name: "other", Version: "2", Status: "completed"},
	}, Matches: []report.Vulnerability{
		{ID: "GHSA-first", DependencyIDs: []string{"d1", "d1", "d2"}, DatabaseModified: "first"},
		{ID: "GHSA-first", DependencyIDs: []string{"d2"}, DatabaseModified: "later"},
		{ID: "GHSA-second", DependencyIDs: []string{"d2"}},
	}}
	got, err := Export(analysis)
	if err != nil || len(got.Records) != 2 {
		t.Fatal(got, err)
	}
	want := []ID{{ID: "GHSA-first", Modified: "first"}, {ID: "GHSA-second"}}
	if !reflect.DeepEqual(got.Records[0].Vulnerabilities, want) || got.Records[1].Vulnerabilities == nil || len(got.Records[1].Vulnerabilities) != 0 {
		t.Fatal(got)
	}
	raw, _ := json.Marshal(got)
	if parsed, err := ParseCache(raw); err != nil || !reflect.DeepEqual(parsed, got) {
		t.Fatal(parsed, err)
	}
	if _, err := Export(report.VulnerabilityReport{}); err == nil {
		t.Fatal("missing query time")
	}
	large := report.VulnerabilityReport{QueriedAt: analysis.QueriedAt}
	for i := range 2000 {
		large.Queries = append(large.Queries, report.VulnerabilityQuery{
			DependencyID: strconv.Itoa(i),
			Status:       "completed",
			Ecosystem:    "npm",
			Name:         strings.Repeat("n", 200) + strconv.Itoa(i),
			Version:      "1.2.3",
		})
	}
	if _, err := Export(large); err == nil {
		t.Fatal("oversize export")
	}
}

func TestCompletedCoordinateCacheRoundTripAtResultLimits(t *testing.T) {
	for _, count := range []int{1024, 1025, 4096, 4097} {
		for _, duplicate := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/duplicate=%t", count, duplicate), func(t *testing.T) {
				r := paginatedResult(t, count, duplicate)
				wantStatus, wantCompleteness, wantMatches := "completed", report.Complete, count
				if count > 4096 {
					wantStatus, wantCompleteness, wantMatches = "result_limit", report.Partial, 4096
				} else if duplicate {
					wantMatches--
				}
				if r.Queries[0].Status != wantStatus || r.Completeness != wantCompleteness || len(r.Matches) != wantMatches {
					t.Fatalf("status=%s completeness=%s matches=%d; want %s %s %d", r.Queries[0].Status, r.Completeness, len(r.Matches), wantStatus, wantCompleteness, wantMatches)
				}
				cache, err := Export(r)
				if err != nil {
					t.Fatal(err)
				}
				data, err := json.Marshal(cache)
				if err != nil {
					t.Fatal(err)
				}
				imported, err := ParseCache(data)
				if err != nil {
					t.Fatalf("completed export cannot be imported: %v", err)
				}
				if count > 4096 {
					if len(imported.Records) != 0 {
						t.Fatal("partial results became a complete cached answer")
					}
				} else if len(imported.Records) != 1 || len(imported.Records[0].Vulnerabilities) != wantMatches {
					t.Fatalf("cache lost accepted matches: %+v", imported)
				}
			})
		}
	}
}

func TestCacheImportAndExportShareCoordinateResultCap(t *testing.T) {
	for _, count := range []int{1024, 1025, 4096, 4097} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			r := paginatedResult(t, min(count, 4096), false)
			if count > 4096 {
				r.Matches = append(r.Matches, report.Vulnerability{ID: "A-extra", DependencyIDs: []string{"d"}})
			}
			cache := Cache{
				Version:   1,
				QueriedAt: time.Now().UTC(),
				Records: []Record{{
					Ecosystem:       "npm",
					Name:            "sample",
					Version:         "1.2.3",
					Vulnerabilities: make([]ID, count),
				}},
			}
			for i := range cache.Records[0].Vulnerabilities {
				cache.Records[0].Vulnerabilities[i] = ID{ID: fmt.Sprintf("A-%d", i)}
			}
			data, _ := json.Marshal(cache)
			_, importErr := ParseCache(data)
			_, exportErr := Export(r)
			if (importErr != nil) != (count > 4096) || (exportErr != nil) != (count > 4096) {
				t.Fatalf("count=%d import=%v export=%v", count, importErr, exportErr)
			}
		})
	}
}

func TestCacheByteLimitStillAppliesToAcceptedCoordinateCount(t *testing.T) {
	r := paginatedResult(t, 4096, false)
	for i := range r.Matches {
		r.Matches[i].DatabaseModified = strings.Repeat("x", 128)
	}
	if _, err := Export(r); err == nil {
		t.Fatal("oversized cache export was accepted")
	}
	data, _ := json.Marshal(Cache{Version: 1, QueriedAt: time.Now().UTC(), Records: exportRecords(r)})
	if len(data) <= 256<<10 {
		t.Fatal("fixture did not exceed byte limit")
	}
	if _, err := ParseCache(data); err == nil {
		t.Fatal("oversized cache import was accepted")
	}
}

func TestDuplicateCachedIDsRetainRawCoordinateBudget(t *testing.T) {
	for _, count := range []int{4096, 4097} {
		cache := Cache{
			Version:   1,
			QueriedAt: time.Now().UTC(),
			Records: []Record{{
				Ecosystem:       "npm",
				Name:            "sample",
				Version:         "1.2.3",
				Vulnerabilities: make([]ID, count),
			}},
		}
		for i := range cache.Records[0].Vulnerabilities {
			cache.Records[0].Vulnerabilities[i] = ID{ID: "A-repeated"}
		}
		data, _ := json.Marshal(cache)
		_, err := ParseCache(data)
		if (err != nil) != (count > 4096) {
			t.Fatalf("raw duplicate count=%d error=%v", count, err)
		}
		if err != nil {
			continue
		}
		o := DefaultOptions()
		o.Enabled, o.Offline = true, data
		deps := report.DependencyReport{Declarations: []report.Dependency{{
			ID:               "d",
			Ecosystem:        "npm",
			Module:           "sample",
			DeclaredVersion:  "1.2.3",
			VersionSemantics: "exact-lockfile",
		}}}
		r, err := Check(context.Background(), deps, o, cache.QueriedAt)
		if err != nil || r.Completeness != report.Complete || len(r.Matches) != 1 {
			t.Fatalf("cached duplicate IDs were not deduplicated: matches=%d error=%v", len(r.Matches), err)
		}
	}
}

func TestCacheFallbackSharesCoordinateResultBudgetAndRetainsPositiveEvidence(t *testing.T) {
	for _, cachedCount := range []int{4095, 4096} {
		t.Run(strconv.Itoa(cachedCount), func(t *testing.T) {
			now := time.Now().UTC()
			cache := Cache{
				Version:   1,
				QueriedAt: now,
				Records: []Record{{
					Ecosystem:       "npm",
					Name:            "sample",
					Version:         "1.2.3",
					Vulnerabilities: make([]ID, cachedCount),
				}},
			}
			for i := range cache.Records[0].Vulnerabilities {
				cache.Records[0].Vulnerabilities[i] = ID{ID: fmt.Sprintf("C-%d", i)}
			}
			data, _ := json.Marshal(cache)
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if calls.Add(1) == 1 {
					_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"A-live-positive"}],"next_page_token":"next"}]}`))
				} else {
					w.WriteHeader(http.StatusServiceUnavailable)
				}
			}))
			defer server.Close()
			o := DefaultOptions()
			o.Enabled, o.AllowNetwork, o.AllowLoopback, o.Endpoint, o.Offline = true, true, true, server.URL, data
			deps := report.DependencyReport{Declarations: []report.Dependency{{
				ID:               "d",
				Ecosystem:        "npm",
				Module:           "sample",
				DeclaredVersion:  "1.2.3",
				VersionSemantics: "exact-lockfile",
			}}}
			r, err := Check(context.Background(), deps, o, now)
			wantStatus, wantCompleteness := "cached", report.Complete
			if cachedCount == 4096 {
				wantStatus, wantCompleteness = "result_limit", report.Partial
			}
			if err != nil || calls.Load() != 2 || r.Completeness != wantCompleteness || r.Queries[0].Status != wantStatus || len(r.Matches) != 4096 {
				t.Fatalf("fallback exceeded or reset result budget: error=%v calls=%d completeness=%s status=%s matches=%d", err, calls.Load(), r.Completeness, r.Queries[0].Status, len(r.Matches))
			}
			if r.Matches[0].ID != "A-live-positive" {
				t.Fatal("previous positive evidence was discarded")
			}
		})
	}
}

func TestCacheValidationBoundaries(t *testing.T) {
	at := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	valid := Cache{
		Version:   1,
		QueriedAt: at,
		Records: []Record{{
			Ecosystem:       "npm",
			Name:            "sample",
			Version:         "1.2.3",
			Vulnerabilities: []ID{{ID: "GHSA-valid"}},
		}},
	}
	encode := func(c Cache) []byte {
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := encode(valid)
	if got, err := ParseCache(raw); err != nil || !reflect.DeepEqual(got, valid) {
		t.Fatal(got, err)
	}
	for _, alter := range []func(*Cache){
		func(c *Cache) { c.Version = 3 }, func(c *Cache) { c.QueriedAt = time.Time{} }, func(c *Cache) { c.Records = nil },
		func(c *Cache) { c.Records = append(c.Records, c.Records[0]) },
		func(c *Cache) { c.Records[0].Name = "" }, func(c *Cache) { c.Records[0].Version = "" },
		func(c *Cache) { c.Records[0].Ecosystem = "" }, func(c *Cache) { c.Records[0].Name = strings.Repeat("a", 257) },
		func(c *Cache) { c.Records[0].Version = strings.Repeat("a", 257) }, func(c *Cache) { c.Records[0].Vulnerabilities = nil },
		func(c *Cache) { c.Records[0].Vulnerabilities = []ID{{ID: "bad\nID"}} },
		func(c *Cache) { c.Records[0].Vulnerabilities = make([]ID, 1025) }, func(c *Cache) { c.Records = make([]Record, 4097) },
	} {
		c := valid
		c.Records = append([]Record(nil), valid.Records...)
		alter(&c)
		if _, err := ParseCache(encode(c)); err == nil {
			t.Fatalf("invalid cache admitted %+v", c)
		}
	}
	for _, text := range []string{`{`, `{"version":1,"version":1}`, `{"version":1,"queried_at":"2026-10-28T00:00:00Z","records":[],"unknown":1}`, strings.Repeat(" ", maxResponse+1)} {
		if _, err := ParseCache([]byte(text)); err == nil {
			t.Fatal("invalid cache admitted")
		}
	}
}

func TestCheckRejectsInvalidEnabledConfiguration(t *testing.T) {
	o := DefaultOptions()
	o.Enabled = true
	o.MaxQueries = 0
	r, err := Check(context.Background(), report.DependencyReport{}, o, time.Now())
	if err == nil || !r.Enabled || len(r.Queries) != 0 || len(r.Matches) != 0 {
		t.Fatalf("invalid enabled configuration became an observation: error=%v report=%+v", err, r)
	}
}

func TestCheckRejectsNilContextBeforeQuerying(t *testing.T) {
	o := DefaultOptions()
	o.Enabled, o.AllowNetwork = true, true
	r, err := Check(nil, report.DependencyReport{}, o, time.Now())
	if err == nil || !r.Enabled || len(r.Queries) != 0 || len(r.Matches) != 0 {
		t.Fatalf("nil context became an observation: error=%v report=%+v", err, r)
	}
}

func TestCachedExactAnswerDoesNotCompleteAnIncompleteManifestInventory(t *testing.T) {
	now := time.Now().UTC()
	data, err := json.Marshal(Cache{
		Version:   1,
		QueriedAt: now,
		Records: []Record{{
			Ecosystem:       "npm",
			Name:            "sample",
			Version:         "1.2.3",
			Vulnerabilities: []ID{},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	o := DefaultOptions()
	o.Enabled, o.Offline = true, data
	deps := report.DependencyReport{
		Manifests: []report.DependencyManifest{{Path: "package-lock.json", Status: "parse_error"}},
		Declarations: []report.Dependency{{
			ID:               "d",
			Ecosystem:        "npm",
			Module:           "sample",
			DeclaredVersion:  "1.2.3",
			VersionSemantics: "exact-lockfile",
		}},
	}
	r, err := Check(context.Background(), deps, o, now)
	if err != nil || r.Completeness != report.Partial || len(r.Queries) != 1 || r.Queries[0].Status != "cached" || len(r.Matches) != 0 {
		t.Fatalf("exact cached answer erased incomplete manifest scope: error=%v report=%+v", err, r)
	}
}

func TestVulnerabilityOptionLimitsAndMode(t *testing.T) {
	for _, alter := range []func(*Options){
		func(o *Options) { o.Timeout = 0 }, func(o *Options) { o.Timeout = 2*time.Minute + 1 },
		func(o *Options) { o.MaxQueries = 0 }, func(o *Options) { o.MaxQueries = 8193 },
		func(o *Options) { o.MaxRequests = 0 }, func(o *Options) { o.MaxRequests = 257 },
		func(o *Options) { o.MaxCacheAge = time.Minute - 1 }, func(o *Options) { o.MaxCacheAge = 366 * 24 * time.Hour },
		func(o *Options) { o.AllowNetwork = true }, func(o *Options) { o.AllowLoopback = true }, func(o *Options) { o.RootCAs = x509.NewCertPool() },
		func(o *Options) { o.Offline = []byte(`{}`) },
		func(o *Options) { o.Enabled = true; o.AllowNetwork = true; o.Endpoint = "file:///tmp/cache" },
		func(o *Options) { o.Enabled = true; o.Offline = []byte(strings.Repeat("x", maxResponse+1)) },
		func(o *Options) { o.Enabled = true; o.Offline = []byte(`{}`) },
	} {
		o := DefaultOptions()
		alter(&o)
		if err := o.Validate(); err == nil {
			t.Fatalf("invalid options admitted %+v", o)
		}
	}
	if err := DefaultOptions().Validate(); err != nil {
		t.Fatal(err)
	}
	o := DefaultOptions()
	o.Enabled = true
	o.AllowNetwork = true
	if _, err := Check(nil, report.DependencyReport{}, o, time.Now()); err == nil {
		t.Fatal("nil context")
	}
}

func TestResponseShapeAndContentGrammar(t *testing.T) {
	for _, tc := range []struct {
		text  string
		valid bool
	}{
		{text: `{"results":[{}]}`, valid: true},
		{text: `{"results":[{"vulns":[],"next_page_token":"next"}]}`, valid: true},
		{text: `{"results":[{"vulns":[{"id":"GHSA-valid","modified":"today"}]}]}`, valid: true},
		{text: `null`, valid: false},
		{text: `{"results":null}`, valid: false},
		{text: `{"results":[]}`, valid: false},
		{text: `{"results":[null]}`, valid: false},
		{text: `{"results":[{"error":null}]}`, valid: false},
		{text: `{"results":[{"next_page_token":1}]}`, valid: false},
		{text: `{"results":[{"vulns":{}}]}`, valid: false},
		{text: `{"results":[{"vulns":[null]}]}`, valid: false},
		{text: `{"results":[{"vulns":[{}]}]}`, valid: false},
		{text: `{"results":[{"vulns":[{"id":"bad\nID"}]}]}`, valid: false},
		{text: `{"results":[{"vulns":[{"id":"GHSA-valid","modified":false}]}]}`, valid: false},
		{text: fmt.Sprintf(`{"results":[{"next_page_token":%q}]}`, strings.Repeat("t", 4097)), valid: false},
		{
			text:  fmt.Sprintf(`{"results":[{"vulns":[{"id":"GHSA-valid","modified":%q}]}]}`, strings.Repeat("t", 129)),
			valid: false,
		},
	} {
		if _, valid := decodeQueryResponse(context.Background(), []byte(tc.text), 1); valid != tc.valid {
			t.Fatalf("%s valid=%v", tc.text, valid)
		}
	}
}

func TestResponseRejectsCaseAliasedFields(t *testing.T) {
	for _, body := range []string{
		`{"results":[{"vulns":[{"id":"GHSA-retained"}]}],"RESULTS":[{}]}`,
		`{"results":[{"vulns":[{"id":"GHSA-retained"}],"VULNS":[]}]}`,
		`{"results":[{"next_page_token":"more","NEXT_PAGE_TOKEN":""}]}`,
		`{"results":[{"vulns":[{"id":"GHSA-retained","ID":"GHSA-other"}]}]}`,
		`{"results":[{"vulns":[{"id":"GHSA-retained","modified":"first","MODIFIED":"second"}]}]}`,
	} {
		t.Run(body, func(t *testing.T) {
			if result, valid := decodeQueryResponse(t.Context(), []byte(body), 1); valid {
				t.Fatalf("ambiguous response accepted: %+v", result)
			}
		})
	}
}

func TestCacheRejectsCaseAliasedFields(t *testing.T) {
	for _, body := range []string{
		`{"version":1,"queried_at":"2026-10-28T00:00:00Z","records":[{"ecosystem":"npm","name":"sample","version":"1","vulnerabilities":[{"id":"GHSA-retained"}]}],"RECORDS":[]}`,
		`{"version":1,"queried_at":"2026-10-28T00:00:00Z","records":[{"ecosystem":"npm","name":"sample","version":"1","vulnerabilities":[{"id":"GHSA-retained"}],"VULNERABILITIES":[]}]}`,
		`{"version":1,"queried_at":"2026-10-28T00:00:00Z","records":[{"ecosystem":"npm","name":"sample","version":"1","vulnerabilities":[{"id":"GHSA-retained","ID":"GHSA-other"}]}]}`,
	} {
		t.Run(body, func(t *testing.T) {
			if cache, err := ParseCache([]byte(body)); err == nil {
				t.Fatalf("ambiguous cache accepted: %+v", cache)
			}
		})
	}
}

func TestQueryBudgetCountsDistinctCoordinates(t *testing.T) {
	deps := dependencies()
	deps.Declarations[2].VersionSemantics = report.VersionExactLockfile
	deps.Declarations[2].DeclaredVersion = "2.0.0"
	duplicate := deps.Declarations[0]
	duplicate.ID = "d4"
	deps.Declarations = append(deps.Declarations, duplicate)
	options := DefaultOptions()
	options.MaxQueries = 2
	r := report.VulnerabilityReport{Completeness: report.Complete}
	groups := groupQueries(deps, options, &r)
	if len(groups) != 2 || len(r.Queries) != 4 || r.Completeness != report.Complete {
		t.Fatalf("duplicate declarations consumed distinct-coordinate budget: groups=%d report=%+v", len(groups), r)
	}
	if !reflect.DeepEqual(groups[0].indices, []int{0, 1, 3}) || !reflect.DeepEqual(groups[1].indices, []int{2}) {
		t.Fatalf("declaration associations lost: %+v %+v", groups[0].indices, groups[1].indices)
	}
}

func dependencies() report.DependencyReport {
	return report.DependencyReport{
		Manifests: []report.DependencyManifest{{
			Path:   "package-lock.json",
			Status: "completed",
		}},
		Declarations: []report.Dependency{{
			ID:               "d1",
			Ecosystem:        "npm",
			Module:           "sample",
			DeclaredVersion:  "1.2.3",
			VersionSemantics: "exact-lockfile",
		}, {
			ID:               "d2",
			Ecosystem:        "npm",
			Module:           "sample",
			DeclaredVersion:  "1.2.3",
			VersionSemantics: "exact-lockfile",
		}, {
			ID:               "d3",
			Ecosystem:        "npm",
			Module:           "other",
			DeclaredVersion:  "unresolved",
			VersionSemantics: "unresolved",
		}},
	}
}

// Feed valid provider pages through the same decode/accumulate/publish path as
// queryBatch, without requiring a listening socket or executing artifact code.
func paginatedResult(t *testing.T, count int, duplicate bool) report.VulnerabilityReport {
	t.Helper()
	r := report.VulnerabilityReport{
		Completeness: report.Complete,
		QueriedAt:    time.Now().UTC().Format(time.RFC3339),
		Queries: []report.VulnerabilityQuery{{
			DependencyID: "d",
			Ecosystem:    "npm",
			Name:         "sample",
			Version:      "1.2.3",
			Status:       "pending",
		}},
	}
	g := &queryGroup{indices: []int{0}, tokens: map[string]struct{}{}}
	set := func(g *queryGroup, status string) { setQueryStatus(g, status, &r) }
	for start := 0; start < count; start += 1024 {
		end := min(start+1024, count)
		ids := make([]ID, 0, end-start)
		for i := start; i < end; i++ {
			id := i
			if duplicate && i == count-1 {
				id = 0
			}
			ids = append(ids, ID{ID: fmt.Sprintf("A-%d", id)})
		}
		next := ""
		if end < count {
			next = strconv.Itoa(end)
		}
		body, _ := json.Marshal(map[string]any{"results": []any{map[string]any{"vulns": ids, "next_page_token": next}}})
		out, valid := decodeQueryResponse(context.Background(), body, 1)
		if !valid {
			t.Fatal("valid provider page was rejected")
		}
		applyQueryResponse(out, []*queryGroup{g}, set, set)
	}
	collectMatches([]*queryGroup{g}, &r)
	return r
}

func TestOfflineCheckCanBeExportedWithoutRefreshingItsAge(t *testing.T) {
	now := time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC)
	options, original := cachedOptions(t, now.Add(-6*24*time.Hour))
	deps := report.DependencyReport{Declarations: []report.Dependency{cachedDependency()}}
	result, err := Check(t.Context(), deps, options, now)
	if err != nil || result.Completeness != report.Complete || len(result.Matches) != 1 {
		t.Fatal(result, err)
	}
	exported, err := Export(result)
	if err != nil || !exported.QueriedAt.Equal(original.QueriedAt) || len(exported.Records) != 1 || len(exported.Records[0].Vulnerabilities) != 1 {
		t.Fatalf("cached evidence or original age lost: %+v (%v)", exported, err)
	}
	options.Offline, err = json.Marshal(exported)
	if err != nil {
		t.Fatal(err)
	}
	expired, err := Check(t.Context(), deps, options, original.QueriedAt.Add(options.MaxCacheAge+time.Second))
	if err != nil || expired.Completeness != report.Partial || len(expired.Matches) != 0 {
		t.Fatalf("export renewed stale data: %+v (%v)", expired, err)
	}
}

func TestMixedNetworkAndCachedExportUsesOldestQueryTime(t *testing.T) {
	now := time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC)
	options, original := cachedOptions(t, now.Add(-6*24*time.Hour))
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) != 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-live"}]},{"next_page_token":"next"}]}`)); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	options.AllowNetwork, options.AllowLoopback, options.Endpoint = true, true, server.URL
	deps := report.DependencyReport{Declarations: []report.Dependency{{
		ID: "fresh", Ecosystem: "npm", Module: "fresh", DeclaredVersion: "1.2.3", VersionSemantics: report.VersionExactDeclaration,
	}, cachedDependency()}}
	result, err := Check(t.Context(), deps, options, now)
	if err != nil || result.Completeness != report.Complete || len(result.Matches) != 2 || requests.Load() != 2 {
		t.Fatal(result, err)
	}
	exported, err := Export(result)
	if err != nil || len(exported.Records) != 2 || !exported.QueriedAt.Equal(original.QueriedAt) {
		t.Fatalf("mixed export dropped or refreshed cached data: %+v (%v)", exported, err)
	}
}

func cachedDependency() report.Dependency {
	return report.Dependency{ID: "cached", Ecosystem: "npm", Module: "sample", DeclaredVersion: "1.2.3", VersionSemantics: report.VersionExactDeclaration}
}

func cachedOptions(t *testing.T, at time.Time) (Options, Cache) {
	t.Helper()
	cache := Cache{Version: 1, QueriedAt: at, Records: []Record{{
		Ecosystem: "npm", Name: "sample", Version: "1.2.3", Vulnerabilities: []ID{{ID: "GHSA-cached"}},
	}}}
	options := DefaultOptions()
	options.Enabled = true
	var err error
	options.Offline, err = json.Marshal(cache)
	if err != nil {
		t.Fatal(err)
	}
	return options, cache
}

func classifiedCache(at time.Time) Cache {
	return Cache{Version: 2, QueriedAt: at, Records: []Record{{
		Ecosystem: "npm", Name: "sample", Version: "1.2.3",
		Vulnerabilities: []ID{{ID: "MAL-fixture", Kind: report.AdvisoryMaliciousPackage, Modified: at.Add(-time.Hour).Format(time.RFC3339Nano), Source: report.AdvisorySource{
			Name: "operator-intel", URL: "https://example.invalid/intel/MAL-fixture", Revision: "snapshot-1",
		}}},
	}}}
}

func TestClassifiedCacheValidation(t *testing.T) {
	at := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	valid := classifiedCache(at)
	raw, _ := json.Marshal(valid)
	parsed, err := ParseCache(raw)
	if err != nil || !reflect.DeepEqual(parsed, valid) {
		t.Fatalf("classified cache did not round trip: %+v %v", parsed, err)
	}
	for _, tc := range []struct {
		name  string
		alter func(*Cache)
	}{
		{"legacy-with-metadata", func(c *Cache) { c.Version = 1 }},
		{"unknown-kind", func(c *Cache) { c.Records[0].Vulnerabilities[0].Kind = "source-controlled-severity" }},
		{"missing-source", func(c *Cache) { c.Records[0].Vulnerabilities[0].Source = report.AdvisorySource{} }},
		{"missing-revision", func(c *Cache) { c.Records[0].Vulnerabilities[0].Source.Revision = "" }},
		{"invalid-source-name", func(c *Cache) { c.Records[0].Vulnerabilities[0].Source.Name = "PRIVATE\nSOURCE" }},
		{"credential-url", func(c *Cache) {
			c.Records[0].Vulnerabilities[0].Source.URL = "https://user:PRIVATE@example.invalid/feed"
		}},
		{"query-url", func(c *Cache) {
			c.Records[0].Vulnerabilities[0].Source.URL = "https://example.invalid/feed?token=PRIVATE"
		}},
		{"non-https-source", func(c *Cache) { c.Records[0].Vulnerabilities[0].Source.URL = "file:///PRIVATE/feed" }},
		{"missing-modified", func(c *Cache) { c.Records[0].Vulnerabilities[0].Modified = "" }},
		{"invalid-modified", func(c *Cache) { c.Records[0].Vulnerabilities[0].Modified = "PRIVATE" }},
		{"future-modified", func(c *Cache) { c.Records[0].Vulnerabilities[0].Modified = at.Add(time.Hour).Format(time.RFC3339) }},
		{"conflicting-source", func(c *Cache) {
			v := c.Records[0].Vulnerabilities[0]
			v.Source.Revision = "other"
			c.Records[0].Vulnerabilities = append(c.Records[0].Vulnerabilities, v)
		}},
		{"conflicting-kind", func(c *Cache) {
			c.Records[0].Vulnerabilities = append(c.Records[0].Vulnerabilities, ID{ID: "MAL-fixture"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c Cache
			if json.Unmarshal(raw, &c) != nil {
				t.Fatal("invalid fixture")
			}
			tc.alter(&c)
			data, _ := json.Marshal(c)
			if _, err := ParseCache(data); err == nil || strings.Contains(err.Error(), "PRIVATE") {
				t.Fatalf("invalid classified metadata accepted or leaked: %v", err)
			}
		})
	}
	for _, tc := range []struct{ name, from, to string }{
		{"null-kind", `"kind":"malicious-package"`, `"kind":null`},
		{"kind-alias", `"kind":`, `"Kind":`},
		{"source-alias", `"source":`, `"Source":`},
		{"url-alias", `"url":`, `"URL":`},
		{"null-provenance", `"source":{"name":"operator-intel","url":"https://example.invalid/intel/MAL-fixture","revision":"snapshot-1"}`, `"source":null`},
		{"null-revision", `"revision":"snapshot-1"`, `"revision":null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseCache([]byte(strings.Replace(string(raw), tc.from, tc.to, 1))); err == nil {
				t.Fatal("ambiguous classified cache accepted")
			}
		})
	}
}

func TestClassifiedCacheExactnessFreshnessAndExport(t *testing.T) {
	at := time.Date(2026, 11, 3, 12, 0, 0, 250000000, time.UTC)
	for _, tc := range []struct {
		name                string
		alter               func(*Cache, *report.Dependency)
		wantMatch, complete bool
	}{
		{name: "malicious", wantMatch: true, complete: true},
		{name: "no-ids", alter: func(c *Cache, _ *report.Dependency) { c.Records[0].Vulnerabilities = []ID{} }, complete: true},
		{name: "wrong-version", alter: func(_ *Cache, d *report.Dependency) { d.DeclaredVersion = "1.2.4" }},
		{name: "wrong-package", alter: func(_ *Cache, d *report.Dependency) { d.Module = "sample-other" }},
		{name: "wrong-ecosystem", alter: func(_ *Cache, d *report.Dependency) { d.Ecosystem = "PyPI" }},
		{name: "range", alter: func(_ *Cache, d *report.Dependency) { d.VersionSemantics = report.VersionUnresolved }},
		{name: "stale", alter: func(c *Cache, _ *report.Dependency) {
			c.QueriedAt = at.Add(-8 * 24 * time.Hour)
			c.Records[0].Vulnerabilities[0].Modified = c.QueriedAt.Add(-time.Hour).Format(time.RFC3339Nano)
		}},
		{name: "future-cache", alter: func(c *Cache, _ *report.Dependency) { c.QueriedAt = at.Add(time.Hour) }},
		{name: "duplicate-identical", alter: func(c *Cache, _ *report.Dependency) {
			c.Records[0].Vulnerabilities = append(c.Records[0].Vulnerabilities, c.Records[0].Vulnerabilities[0])
		}, wantMatch: true, complete: true},
		{name: "fractional-modified", alter: func(c *Cache, _ *report.Dependency) {
			c.Records[0].Vulnerabilities[0].Modified = at.Add(-time.Millisecond).Format(time.RFC3339Nano)
		}, wantMatch: true, complete: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache, dep := classifiedCache(at), cachedDependency()
			if tc.alter != nil {
				tc.alter(&cache, &dep)
			}
			o := DefaultOptions()
			o.Enabled = true
			o.Offline, _ = json.Marshal(cache)
			r, err := Check(t.Context(), report.DependencyReport{Declarations: []report.Dependency{dep}}, o, at)
			wantMatches := 0
			if tc.wantMatch {
				wantMatches = 1
			}
			if err != nil || len(r.Matches) != wantMatches || (r.Completeness == report.Complete) != tc.complete {
				t.Fatalf("classified query mismatch: %+v %v", r, err)
			}
			if !tc.wantMatch {
				return
			}
			v := r.Matches[0]
			if v.Kind != report.AdvisoryMaliciousPackage || v.Source != cache.Records[0].Vulnerabilities[0].Source || v.DatabaseModified != cache.Records[0].Vulnerabilities[0].Modified || r.DatabaseSHA256 == "" {
				t.Fatal("classified evidence lost", v)
			}
			exported, err := Export(r)
			if err != nil || exported.Version != 2 || !exported.QueriedAt.Equal(cache.QueriedAt) || len(exported.Records[0].Vulnerabilities) != 1 {
				t.Fatalf("export downgraded metadata, lost age or precision: %+v %v", exported, err)
			}
			data, _ := json.Marshal(exported)
			if _, err := ParseCache(data); err != nil {
				t.Fatal(err)
			}
			r.Matches = append(r.Matches, report.Vulnerability{ID: v.ID, DependencyIDs: v.DependencyIDs})
			if _, err := Export(r); err == nil {
				t.Fatal("export silently erased conflicting classification")
			}
		})
	}
}

func TestQuerybatchCannotSupplyCacheClassification(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"MAL-unclassified","kind":"malicious-package","source":"PRIVATE_UNTRUSTED_FIELD"}]}]}`))
	}))
	defer srv.Close()
	o := DefaultOptions()
	o.Enabled, o.AllowNetwork, o.AllowLoopback, o.Endpoint = true, true, true, srv.URL
	r, err := Check(t.Context(), report.DependencyReport{Declarations: []report.Dependency{cachedDependency()}}, o, time.Now())
	if err != nil || r.Completeness != report.Complete || calls.Load() != 1 || len(r.Matches) != 1 || r.Matches[0].Kind != "" || r.Matches[0].Source != (report.AdvisorySource{}) {
		t.Fatalf("querybatch fields changed trusted classification: %+v %v", r, err)
	}
}

func TestClassifiedCacheRemainsAuthoritativeWithNetwork(t *testing.T) {
	var sourceCalls atomic.Int32
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sourceCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer source.Close()
	at := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name              string
		negative, missing bool
		stale, mixed      bool
		calls, matches    int
		complete          bool
	}{
		{name: "malicious", matches: 1, complete: true},
		{name: "negative", negative: true, complete: true},
		{name: "missing", missing: true, calls: 1, matches: 1},
		{name: "stale", stale: true, calls: 1, matches: 1},
		{name: "mixed", mixed: true, calls: 1, matches: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-live"}]}]}`))
			}))
			defer server.Close()
			cache := classifiedCache(at.Add(-time.Hour))
			cache.Records[0].Vulnerabilities[0].Source.URL = source.URL + "/intel"
			if tc.negative {
				cache.Records[0].Vulnerabilities = []ID{}
			}
			if tc.missing {
				cache.Records = []Record{}
			}
			if tc.stale {
				cache.QueriedAt = at.Add(-8 * 24 * time.Hour)
				cache.Records[0].Vulnerabilities[0].Modified = cache.QueriedAt.Add(-time.Hour).Format(time.RFC3339)
			}
			o := DefaultOptions()
			o.Enabled, o.AllowNetwork, o.AllowLoopback, o.Endpoint = true, true, true, server.URL
			o.Offline, _ = json.Marshal(cache)
			deps := report.DependencyReport{Declarations: []report.Dependency{cachedDependency()}}
			if tc.mixed {
				deps.Declarations = append(deps.Declarations, report.Dependency{ID: "other", Ecosystem: "npm", Module: "other", DeclaredVersion: "2.0.0", VersionSemantics: report.VersionExactDeclaration})
			}
			r, err := Check(t.Context(), deps, o, at)
			if err != nil || !r.ClassifiedCache || (r.Completeness == report.Complete) != tc.complete || calls.Load() != int32(tc.calls) || len(r.Matches) != tc.matches {
				t.Fatalf("network replaced classified coverage: %+v calls=%d error=%v", r, calls.Load(), err)
			}
			if !tc.complete && r.Queries[len(r.Queries)-1].Status != "classification_not_cached" {
				t.Fatalf("unclassified network response closed malware gap: %+v", r.Queries)
			}
			exported, err := Export(r)
			if err != nil || exported.Version != 2 {
				t.Fatalf("export lost classification scope: %+v %v", exported, err)
			}
			if tc.missing || tc.stale {
				if len(exported.Records) != 0 {
					t.Fatal("ordinary online result exported as malware negative")
				}
			} else if !exported.QueriedAt.Equal(cache.QueriedAt) || len(exported.Records) != 1 || tc.negative && len(exported.Records[0].Vulnerabilities) != 0 || !tc.negative && exported.Records[0].Vulnerabilities[0].Kind != report.AdvisoryMaliciousPackage {
				t.Fatalf("classified cache evidence or negative scope lost: %+v", exported)
			}
		})
	}
	if sourceCalls.Load() != 0 {
		t.Fatal("advisory provenance URL was fetched")
	}
}

func TestExportCannotInventClassifiedCacheCoverage(t *testing.T) {
	at := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	r := report.VulnerabilityReport{
		Enabled: true, QueriedAt: at.Format(time.RFC3339), Completeness: report.Complete,
		Queries: []report.VulnerabilityQuery{{DependencyID: "dep", Ecosystem: "npm", Name: "sample", Version: "1.2.3", Status: report.OutcomeCompleted}},
		Matches: []report.Vulnerability{{ID: "GHSA-fixture", DependencyIDs: []string{"dep"}, Kind: "vulnerability"}},
	}
	if _, err := Export(r); err == nil {
		t.Fatal("metadata silently promoted ordinary query results to malware coverage")
	}
	r.ClassifiedCache = true
	r.DatabaseSHA256 = strings.Repeat("a", 64)
	if _, err := Export(r); err == nil {
		t.Fatal("ordinary online outcome exported as a classified answer")
	}
}

func TestExactCacheCoordinatesCannotAlias(t *testing.T) {
	at := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	for _, version := range []int{1, 2} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			cache := classifiedCache(at)
			cache.Version = version
			if version == 1 {
				cache.Records[0].Vulnerabilities = []ID{{ID: "GHSA-fixture"}}
			}
			cache.Records[0].Name = "sample\x00scope"
			dep := cachedDependency()
			dep.Ecosystem, dep.Module = "npm\x00sample", "scope"
			o := DefaultOptions()
			o.Enabled = true
			o.Offline, _ = json.Marshal(cache)
			r, err := Check(t.Context(), report.DependencyReport{Declarations: []report.Dependency{dep}}, o, at)
			if err != nil || len(r.Matches) != 0 || r.Completeness != report.Partial {
				t.Errorf("different coordinate tuples aliased: %+v %v", r, err)
			}
			cache.Records = append(cache.Records, Record{Ecosystem: dep.Ecosystem, Name: dep.Module, Version: dep.DeclaredVersion, Vulnerabilities: []ID{}})
			o.Offline, _ = json.Marshal(cache)
			if _, err := ParseCache(o.Offline); err != nil {
				t.Errorf("distinct coordinate records rejected as duplicates: %v", err)
			}
			exported, err := Export(report.VulnerabilityReport{Enabled: true, ClassifiedCache: version == 2, DatabaseSHA256: strings.Repeat("a", 64), QueriedAt: at.Format(time.RFC3339), Queries: []report.VulnerabilityQuery{
				{DependencyID: "first", Ecosystem: "npm", Name: "sample\x00scope", Version: "1.2.3", Status: report.OutcomeCached},
				{DependencyID: "second", Ecosystem: dep.Ecosystem, Name: dep.Module, Version: dep.DeclaredVersion, Status: report.OutcomeCached},
			}})
			if err != nil || len(exported.Records) != 2 {
				t.Errorf("export merged distinct coordinate tuples: %+v %v", exported, err)
			}
		})
	}
}

func TestExportRejectsZeroQueryTime(t *testing.T) {
	for _, classified := range []bool{false, true} {
		_, err := Export(report.VulnerabilityReport{ClassifiedCache: classified, QueriedAt: "0001-01-01T00:00:00Z"})
		if err == nil {
			t.Fatal("Export returned a cache which ParseCache rejects as undated")
		}
	}
}

func TestExportRejectsBrokenClassifiedReports(t *testing.T) {
	at := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	o := DefaultOptions()
	o.Enabled = true
	o.Offline, _ = json.Marshal(classifiedCache(at))
	original, err := Check(t.Context(), report.DependencyReport{Declarations: []report.Dependency{cachedDependency()}}, o, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*report.VulnerabilityReport)
	}{
		{"disabled", func(r *report.VulnerabilityReport) { r.Enabled = false }},
		{"missing-hash", func(r *report.VulnerabilityReport) { r.DatabaseSHA256 = "" }},
		{"missing-association", func(r *report.VulnerabilityReport) { r.Matches[0].DependencyIDs = nil }},
		{"unknown-association", func(r *report.VulnerabilityReport) { r.Matches[0].DependencyIDs = []string{"unknown"} }},
		{"online-outcome", func(r *report.VulnerabilityReport) { r.Queries[0].Status = report.OutcomeCompleted }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, _ := json.Marshal(original)
			var changed report.VulnerabilityReport
			if err := json.Unmarshal(data, &changed); err != nil {
				t.Fatal(err)
			}
			tc.edit(&changed)
			if cache, err := Export(changed); err == nil {
				t.Fatalf("malformed classified evidence exported, possibly as a clean coordinate: %+v", cache)
			}
		})
	}
}

func TestCacheRFC3339(t *testing.T) {
	for _, stamp := range []string{"2024-01-01T01:00:00+24:00", "2024-01-01T01:00:00-03:60", "2024-01-01T1:00:00Z"} {
		raw := []byte(`{"version":1,"queried_at":"` + stamp + `","records":[]}`)
		if _, err := ParseCache(raw); err == nil {
			t.Errorf("cache accepted %s", stamp)
		}
		if _, err := Export(report.VulnerabilityReport{QueriedAt: stamp}); err == nil {
			t.Errorf("export accepted %s", stamp)
		}
	}
	cache, err := ParseCache([]byte(`{"version":1,"queried_at":"1996-12-19t16:39:57-08:00","records":[]}`))
	if err != nil || !cache.QueriedAt.Equal(time.Date(1996, 12, 20, 0, 39, 57, 0, time.UTC)) {
		t.Fatalf("wrong query instant: %v %v", cache.QueriedAt, err)
	}
}

func TestPartialPagePreservesCompatibleCachedDetail(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	at := now.Add(-time.Hour)
	deps := report.DependencyReport{Declarations: []report.Dependency{cachedDependency()}}
	for _, tc := range []struct {
		name, modified string
		conflict       bool
	}{
		{"unspecified", "", false},
		{"same", "2026-12-10T00:00:00.000Z", false},
		{"new revision", "2026-12-11T00:00:00Z", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, `{"results":[{"vulns":[{"id":"GHSA-cached","modified":%q}],"next_page_token":"next"}]}`, tc.modified)
			}))
			defer server.Close()
			o, cache := cachedOptions(t, at)
			id := &cache.Records[0].Vulnerabilities[0]
			id.Detail = &AdvisoryDetail{Summary: "known", Severity: report.Critical}
			id.Modified = "2026-12-10T00:00:00Z"
			o.Offline, _ = json.Marshal(cache)
			o.AllowLoopback, o.AllowNetwork, o.Endpoint, o.MaxRequests = true, true, server.URL, 1
			r, err := Check(t.Context(), deps, o, now)
			if err != nil || len(r.Matches) != 1 {
				t.Fatalf("check: %v %+v", err, r)
			}
			exported, err := Export(r)
			if err != nil || !exported.QueriedAt.Equal(at) {
				t.Fatalf("export: %v %+v", err, exported)
			}
			if tc.conflict {
				if r.Completeness != report.Partial || r.Queries[0].Status != "cache_revision_conflict" || len(exported.Records) != 0 || r.Matches[0].Summary != "" {
					t.Fatalf("revision conflict hidden: %+v", r)
				}
				return
			}
			o = DefaultOptions()
			o.Enabled = true
			o.Offline, _ = json.Marshal(exported)
			again, err := Check(t.Context(), deps, o, now)
			if err != nil || r.Queries[0].Status != report.OutcomeCached || r.Matches[0].Summary != "known" || r.Matches[0].Severity != report.Critical || !reflect.DeepEqual(r.Matches, again.Matches) {
				t.Fatalf("cached detail lost: %v %+v %+v", err, r, again)
			}
		})
	}
}

func TestResultLimitKeepsCachedDetailsWithoutCompletingQuery(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	for _, hasDetail := range []bool{false, true} {
		o, cache := cachedOptions(t, now.Add(-time.Hour))
		if hasDetail {
			cache.Records[0].Vulnerabilities[0].Detail = &AdvisoryDetail{Summary: "known", Severity: report.Critical}
		} else {
			cache.Records[0].Vulnerabilities = []ID{}
		}
		o.Offline, _ = json.Marshal(cache)
		var pages atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			page := pages.Add(1)
			v := make([]ID, maxPageResults)
			for i := range v {
				v[i].ID = "GHSA-cached"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{map[string]any{"vulns": v, "next_page_token": strconv.Itoa(int(page))}}})
		}))
		o.AllowLoopback, o.AllowNetwork, o.Endpoint, o.MaxRequests = true, true, server.URL, 6
		deps := report.DependencyReport{Declarations: []report.Dependency{cachedDependency()}}
		r, err := Check(t.Context(), deps, o, now)
		server.Close()
		if err != nil || len(r.Matches) != 1 || r.Queries[0].Status != statusResultLimit || r.Completeness != report.Partial || (r.Matches[0].Severity == report.Critical) != hasDetail {
			t.Fatalf("detail=%v, result=%+v, error=%v", hasDetail, r, err)
		}
	}
}

func TestExportRequiresUnambiguousAdvisoryDependencies(t *testing.T) {
	for _, classified := range []bool{false, true} {
		t.Run(fmt.Sprintf("classified=%t", classified), func(t *testing.T) {
			r := report.VulnerabilityReport{
				Enabled: true, ClassifiedCache: classified, DatabaseSHA256: strings.Repeat("a", 64),
				QueriedAt: "2026-10-28T00:00:00Z", Completeness: report.Partial,
				Queries: []report.VulnerabilityQuery{
					{DependencyID: "dep", Ecosystem: "npm", Name: "sample", Version: "1.2.3", Status: report.OutcomeCached},
					{DependencyID: "partial", Ecosystem: "npm", Name: "other", Version: "1.0.0", Status: statusRequestLimit},
				},
				Matches: []report.Vulnerability{
					{ID: "GHSA-found", DependencyIDs: []string{"dep", "dep"}},
					{ID: "GHSA-partial", DependencyIDs: []string{"partial"}},
				},
			}

			c, err := Export(r)
			if err != nil || len(c.Records) != 1 || len(c.Records[0].Vulnerabilities) != 1 || c.Records[0].Vulnerabilities[0].ID != "GHSA-found" {
				t.Fatalf("lost completed answer or exported incomplete evidence: %+v, %v", c, err)
			}
			for _, ids := range [][]string{nil, {""}, {"missing"}, {"dep", "missing"}} {
				r.Matches[0].DependencyIDs = ids
				if _, err := Export(r); err == nil {
					t.Errorf("export accepted broken associations %q", ids)
				}
			}

			r.Matches[0].DependencyIDs = []string{"dep"}
			r.Queries[1].DependencyID = "dep"
			r.Matches = r.Matches[:1]
			if _, err := Export(r); err == nil {
				t.Error("export accepted one dependency ID for two coordinates")
			}
		})
	}
}
