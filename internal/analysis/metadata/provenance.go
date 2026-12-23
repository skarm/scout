package metadata

import (
	"regexp"
	"strings"
	"time"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/mcpsnapshot"
	"github.com/skarm/scout/report"
)

func snapshotProvenance(doc mcpsnapshot.Document, asOf time.Time) report.SnapshotProvenance {
	meta := doc.Initialize.Get("_meta")

	p := report.SnapshotProvenance{
		Source:                "operator",
		ServerInfoSHA256:      canonicalHash(doc.Initialize.Get("serverInfo")),
		ProtocolVersionSHA256: canonicalHash(doc.Initialize.Get("protocolVersion")),
		Freshness:             "unknown",
		Order:                 "unknown",
	}
	if !asOf.IsZero() {
		p.AsOf = asOf.UTC().Format(time.RFC3339Nano)
	}

	if meta != nil && meta.Kind != jsonconfig.KindObject {
		p.CapturedAtStatus, p.ExpiresAtStatus = "invalid", "invalid"
		return p
	}

	capture, captureStatus := snapshotTime(meta.Get("scout/captured_at"))
	expiry, expiryStatus := snapshotTime(meta.Get("scout/expires_at"))

	p.CapturedAtStatus, p.ExpiresAtStatus = captureStatus, expiryStatus
	if captureStatus == "valid" && expiryStatus == "valid" {
		p.Order = "invalid"
		if capture.before(expiry) {
			p.Order = "valid"
		}
	}

	if !asOf.IsZero() && p.Order != "invalid" {
		instant := snapshotInstant{second: asOf.Unix(), fraction: strings.TrimPrefix(asOf.Format(".999999999"), ".")}
		switch {
		case captureStatus == "valid" && instant.before(capture):
			p.Freshness = "future"
		case expiryStatus == "valid" && !instant.before(expiry):
			p.Freshness = "expired"
		case p.Order == "valid":
			p.Freshness = "within_interval"
		}
	}

	return p
}

// Preserve fractional precision beyond the nanoseconds accepted by time.Time.
type snapshotInstant struct {
	second   int64
	fraction string
}

func (i snapshotInstant) before(other snapshotInstant) bool {
	return i.second < other.second || i.second == other.second && i.fraction < other.fraction
}

var snapshotTimestamp = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]+))?([Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$`)

func snapshotTime(n *jsonconfig.Node) (snapshotInstant, string) {
	if n == nil {
		return snapshotInstant{}, "missing"
	}

	value, _ := n.Text()

	m := snapshotTimestamp.FindStringSubmatch(value)
	if m == nil {
		return snapshotInstant{}, "invalid"
	}

	t, err := time.Parse(time.RFC3339, strings.ToUpper(m[1]+m[3]))
	if err != nil {
		return snapshotInstant{}, "invalid"
	}

	return snapshotInstant{second: t.Unix(), fraction: strings.TrimRight(m[2], "0")}, "valid"
}
