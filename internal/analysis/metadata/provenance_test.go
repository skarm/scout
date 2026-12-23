package metadata_test

import (
	"slices"
	"testing"
	"time"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/metadata"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/report"
)

func TestOperatorSnapshotProvenance(t *testing.T) {
	const info = `{"version":"PRIVATE_VERSION","name":"PRIVATE_NAME"}`
	node, err := jsonconfig.Parse(t.Context(), info)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, extra, capture, expiry, order string }{
		{"absent", "", "missing", "missing", "unknown"},
		{"malformed", `,"_meta":false`, "invalid", "invalid", "unknown"},
		{"partial", `,"_meta":{"scout/captured_at":"2024-02-29T00:00:00Z"}`, "valid", "missing", "unknown"},
		{"invalid", `,"_meta":{"scout/captured_at":"2023-02-29T00:00:00Z","scout/expires_at":"2023-03-01T22:00:00+24:00"}`, "invalid", "invalid", "unknown"},
		{"untrusted", `,"_meta":{"scout/captured_at":"PRIVATE","scout/expires_at":123}`, "invalid", "invalid", "unknown"},
		{"equal", `,"_meta":{"scout/captured_at":"2023-01-01T00:00:00.10Z","scout/expires_at":"2023-01-01T01:00:00.1+01:00"}`, "valid", "valid", "invalid"},
		{"reversed", `,"_meta":{"scout/captured_at":"2023-01-01T00:00:00Z","scout/expires_at":"2023-01-01T01:00:00+02:00"}`, "valid", "valid", "invalid"},
		{"ordered", `,"_meta":{"scout/captured_at":"2023-01-01T00:00:00.0000000001Z","scout/expires_at":"2023-01-01T00:00:00.0000000002Z"}`, "valid", "valid", "valid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := `{"schema":"scout.mcp-snapshot/v1","source":"https://example.org","initialize":{"serverInfo":` + info + `,"protocolVersion":"PRIVATE_PROTOCOL","capabilities":{}` + tc.extra + `},"tools":{"tools":[]}}`
			docs := snapshotDocuments(t, snapshot)
			var a report.Assessment
			metadata.RemoteServers(t.Context(), docs, document.CapturedAddresses(docs, report.ExtractionReport{}), &a)
			if len(a.RemoteServers) != 1 || a.RemoteServers[0].Provenance == nil {
				t.Fatalf("missing provenance: %+v", a)
			}
			want := report.SnapshotProvenance{Source: "operator", ServerInfoSHA256: metadata.CanonicalHash(node), ProtocolVersionSHA256: metadata.StringValueSHA256("PRIVATE_PROTOCOL"), CapturedAtStatus: tc.capture, ExpiresAtStatus: tc.expiry, Order: tc.order, Freshness: "unknown"}
			if got := *a.RemoteServers[0].Provenance; got != want {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
}

func snapshotDocuments(t *testing.T, snapshot string) []document.File {
	t.Helper()
	return document.PrepareAll(t.Context(), []artifact.File{
		artifact.NewFile("mcp.json", []byte(`{"mcpServers":{"repo":{"url":"https://example.org"}}}`), false),
		artifact.NewFile("snapshot.json", []byte(snapshot), false),
	})
}

func TestSnapshotAsOf(t *testing.T) {
	const interval = `"scout/captured_at":"2025-01-01T01:00:00.2+01:00","scout/expires_at":"2025-01-01T00:00:00.200000001Z"`
	start := time.Date(2025, 1, 1, 0, 0, 0, 200000000, time.UTC)
	for _, tc := range []struct {
		name, meta string
		asOf       time.Time
		want, gap  string
	}{
		{"before", interval, start.Add(-time.Nanosecond), "future", "snapshot_future"},
		{"capture", interval, start, "within_interval", ""},
		{"expiry", interval, start.Add(time.Nanosecond), "expired", "snapshot_expired"},
		{"missing capture", `"scout/expires_at":"2000-01-01T00:00:00Z"`, start, "expired", "snapshot_expired"},
		{"missing expiry", `"scout/captured_at":"2025-01-01T00:00:00.20000000001Z"`, start, "future", "snapshot_future"},
		{"partial", `"scout/captured_at":"2024-01-01T00:00:00Z"`, start, "unknown", ""},
		{"reversed", `"scout/captured_at":"2026-01-01T00:00:00Z","scout/expires_at":"2024-01-01T00:00:00Z"`, start, "unknown", "snapshot_time_invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := `{"schema":"scout.mcp-snapshot/v1","source":"https://example.org","initialize":{"serverInfo":{"version":"1","name":"server"},"protocolVersion":"v1","capabilities":{},"_meta":{` + tc.meta + `}},"tools":{"tools":[]}}`
			docs := snapshotDocuments(t, snapshot)
			var a report.Assessment
			metadata.RemoteServersAt(t.Context(), docs, document.CapturedAddresses(docs, report.ExtractionReport{}), &a, tc.asOf)
			if len(a.RemoteServers) != 1 || a.RemoteServers[0].Provenance == nil {
				t.Fatalf("missing provenance: %+v", a)
			}
			p := a.RemoteServers[0].Provenance
			if p.AsOf != tc.asOf.UTC().Format(time.RFC3339Nano) || p.Freshness != tc.want {
				t.Fatalf("unexpected interval assessment: %+v", p)
			}
			for _, reason := range []string{"snapshot_future", "snapshot_expired", "snapshot_time_invalid"} {
				if slices.ContainsFunc(a.Gaps, func(g report.AnalysisGap) bool { return g.Reason == reason && g.Review }) != (tc.gap == reason) {
					t.Fatalf("want gap %q, got %+v", tc.gap, a.Gaps)
				}
			}
		})
	}
}
