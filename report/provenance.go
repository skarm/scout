package report

// SnapshotProvenance records operator claims without attesting identity or freshness.
type SnapshotProvenance struct {
	AsOf                  string `json:"as_of,omitempty"`
	Source                string `json:"source"`
	ServerInfoSHA256      string `json:"server_info_sha256"`
	ProtocolVersionSHA256 string `json:"protocol_version_sha256"`
	CapturedAtStatus      string `json:"captured_at_status"`
	ExpiresAtStatus       string `json:"expires_at_status"`
	Order                 string `json:"order"`
	Freshness             string `json:"freshness"`
}
