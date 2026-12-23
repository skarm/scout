package metadata_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/metadata"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/report"
)

func inspectCatalog(t *testing.T, caps string, pages ...string) *report.Assessment {
	t.Helper()
	snapshot := fmt.Sprintf(`{"schema":"scout.mcp-snapshot/v1","source":"https://example.invalid","initialize":{"protocolVersion":"1","serverInfo":{"name":"server","version":"1"},"capabilities":%s},"tools":{"tools":[]}}`, caps)
	files := make([]artifact.File, 0, 2+len(pages))
	files = append(files,
		artifact.NewFile(".mcp.json", []byte(`{"mcpServers":{"x":{"url":"https://example.invalid"}}}`), false),
		artifact.NewFile("server.json", []byte(snapshot), false),
	)
	for i, page := range pages {
		data := fmt.Sprintf(`{"schema":"scout.mcp-catalog/v1","snapshot_sha256":"%s","method":"prompts/list",%s}`, artifact.Hash([]byte(snapshot)), page)
		files = append(files, artifact.NewFile(fmt.Sprintf("page-%d.json", i), []byte(data), false))
	}
	docs := document.PrepareAll(t.Context(), files)
	a := &report.Assessment{}
	metadata.RemoteServers(t.Context(), docs, document.CapturedAddresses(docs, report.ExtractionReport{}), a)
	if len(a.RemoteServers) != 1 || a.RemoteServers[0].Snapshot == nil {
		t.Fatalf("missing server %+v", a)
	}
	return a
}

func TestCatalogPageChains(t *testing.T) {
	const first = `"result":{"prompts":[{"name":"SECRET_A"}],"nextCursor":"SECRET_CURSOR"}`
	const last = `"params":{"cursor":"SECRET_CURSOR"},"result":{"prompts":[{"name":"SECRET_B"}]}`
	const whole = `"result":{"prompts":[{"name":"SECRET_A"},{"name":"SECRET_B"}]}`
	const caps = `{"tools":{},"prompts":{}}`
	for _, tc := range []struct {
		name, caps, problem string
		pages               []string
	}{
		{"missing page", caps, "catalog_page_missing", []string{first}},
		{"missing beginning", caps, "catalog_page_missing", []string{last}},
		{"cycle", caps, "catalog_cursor_cycle", []string{first, `"cursor":"SECRET_CURSOR","result":{"prompts":[],"nextCursor":"SECRET_CURSOR"}`}},
		{"duplicate identity", caps, "catalog_duplicate_entry", []string{first, strings.Replace(last, "SECRET_B", "SECRET_A", 1)}},
		{"duplicate beginning", caps, "catalog_duplicate_page", []string{first, first, last}},
		{"orphan", caps, "catalog_orphan_page", []string{whole, last}},
		{"bad page", caps, "catalog_invalid", []string{whole, `"error":{},"result":{"prompts":[]}`}},
		{"bad cursor", caps, "catalog_cursor_invalid", []string{`"cursor":42,"result":{"prompts":[]}`}},
		{"bad argument", caps, "catalog_entry_invalid", []string{`"result":{"prompts":[{"name":"x","arguments":[{"name":"a","required":"false"}]}]}`}},
		{"undeclared", `{"tools":{}}`, "catalog_undeclared", []string{whole}},
		{"bad capability", `{"prompts":{"listChanged":1}}`, "capability_invalid", []string{whole}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := inspectCatalog(t, tc.caps, tc.pages...)
			if len(a.RemoteServers[0].Catalogs) != 0 || !slices.ContainsFunc(a.Gaps, func(g report.AnalysisGap) bool { return g.Review && g.Reason == tc.problem }) {
				t.Fatalf("invalid result %+v", a)
			}
		})
	}
	a := inspectCatalog(t, caps, last, first)
	b := inspectCatalog(t, caps, whole)
	srv := a.RemoteServers[0]
	if len(srv.Catalogs) != 1 || len(b.RemoteServers[0].Catalogs) != 1 {
		t.Fatal("missing catalog")
	}
	c := srv.Catalogs[0]
	if c.SnapshotSHA256 != srv.Snapshot.SHA256 || len(c.Pages) != 2 || c.Source.Path != "page-1.json" || c.Entries != 2 || c.Pages[0].NextCursorSHA256 == "" || c.Pages[0].NextCursorSHA256 != c.Pages[1].CursorSHA256 || c.ContentSHA256 == "" || c.ContentSHA256 != b.RemoteServers[0].Catalogs[0].ContentSHA256 {
		t.Fatal(c)
	}
	data, err := json.Marshal(a)
	if err != nil || strings.Contains(string(data), "SECRET_") {
		t.Fatal("catalog leaked private data", err)
	}
}

func TestCatalogPageReferenceLimit(t *testing.T) {
	snapshot := `{"schema":"scout.mcp-snapshot/v1","source":"https://example.invalid","initialize":{"protocolVersion":"1","serverInfo":{"name":"server","version":"1"},"capabilities":{"prompts":{}}},"tools":{"tools":[]}}`
	servers := make([]string, 257)
	for i := range servers {
		servers[i] = fmt.Sprintf(`"name%d":{"url":"https://example.invalid"}`, i)
	}
	page := func(content string) []byte {
		return []byte(fmt.Sprintf(`{"schema":"scout.mcp-catalog/v1","snapshot_sha256":"%s","method":"prompts/list",%s}`, artifact.Hash([]byte(snapshot)), content))
	}
	files := []artifact.File{
		artifact.NewFile(".mcp.json", []byte(`{"mcpServers":{`+strings.Join(servers, ",")+`}}`), false),
		artifact.NewFile("server.json", []byte(snapshot), false),
		artifact.NewFile("one.json", page(`"result":{"prompts":[],"nextCursor":"abc"}`), false),
		artifact.NewFile("two.json", page(`"cursor":"abc","result":{"prompts":[]}`), false),
	}
	docs := document.PrepareAll(t.Context(), files)
	a := &report.Assessment{}
	metadata.RemoteServers(t.Context(), docs, document.CapturedAddresses(docs, report.ExtractionReport{}), a)
	if len(a.RemoteServers) != 257 || len(a.RemoteServers[255].Catalogs) != 1 || len(a.RemoteServers[256].Catalogs) != 0 || !slices.ContainsFunc(a.Gaps, func(g report.AnalysisGap) bool { return g.Review && g.Reason == "catalog_reference_limit" }) {
		t.Fatal("missing explicit reference limit")
	}
}

func TestCatalogResourceSyntax(t *testing.T) {
	snapshot := `{"schema":"scout.mcp-snapshot/v1","source":"https://example.invalid","initialize":{"protocolVersion":"1","serverInfo":{"name":"server","version":"1"},"capabilities":{"resources":{}}},"tools":{"tools":[]}}`
	page := func(method, field, resource string) []byte {
		return []byte(fmt.Sprintf(`{"schema":"scout.mcp-catalog/v1","snapshot_sha256":"%s","method":"%s","result":{"%s":[{"name":"test",%s}]}}`, artifact.Hash([]byte(snapshot)), method, field, resource))
	}
	for _, tc := range []struct {
		resource, template string
		valid              bool
	}{
		{`"uri":"file:///dir/a%20b","size":0`, `"uriTemplate":"file:///dir/{+path}{?fields*,q:2}"`, true},
		{`"uri":"urn:sample:123","size":42`, `"uriTemplate":"{+base}/resource/{item.id}"`, true},
		{`"uri":"https://example.invalid/x","size":-1`, `"uriTemplate":"item://{name"`, false},
		{`"uri":"https://example.invalid/x","size":1.5`, `"uriTemplate":"item://{}"`, false},
		{`"uri":"relative/path"`, `"uriTemplate":"item://{name,,key}"`, false},
		{`"uri":"https://"`, `"uriTemplate":"item://{name:0}"`, false},
		{`"uri":"urn:bad value"`, `"uriTemplate":"item://{name{key}}"`, false},
		{`"uri":"https://example.invalid/x?bad=%xx"`, `"uriTemplate":"item://name}"`, false},
	} {
		files := []artifact.File{
			artifact.NewFile(".mcp.json", []byte(`{"mcpServers":{"x":{"url":"https://example.invalid"}}}`), false),
			artifact.NewFile("server.json", []byte(snapshot), false),
			artifact.NewFile("resources.json", page("resources/list", "resources", tc.resource), false),
			artifact.NewFile("templates.json", page("resources/templates/list", "resourceTemplates", tc.template), false),
		}
		docs := document.PrepareAll(t.Context(), files)
		a := &report.Assessment{}
		metadata.RemoteServers(t.Context(), docs, document.CapturedAddresses(docs, report.ExtractionReport{}), a)
		if len(a.RemoteServers) != 1 || tc.valid && len(a.RemoteServers[0].Catalogs) != 2 || !tc.valid && len(a.RemoteServers[0].Catalogs) != 0 {
			t.Fatalf("%+v: %+v", tc, a)
		}
	}
}
