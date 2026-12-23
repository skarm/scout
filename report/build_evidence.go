package report

// BuildTarget links a manifest declaration to the exact captured artifact.
// Candidate source paths and project settings carry no build attestation.
type BuildTarget struct {
	Manifest   string `json:"manifest"`
	Field      string `json:"field"`
	Start      int    `json:"byte_start"`
	End        int    `json:"byte_end"`
	Output     string `json:"output"`
	SHA256     string `json:"sha256"`
	Executable bool   `json:"executable"`
}

// PackageEvidence is an offline observation, never an installation guarantee.
type PackageEvidence struct {
	DeclarationID string    `json:"declaration_id"`
	Source        SourceRef `json:"source"`
	Origin        string    `json:"origin"`
	Version       string    `json:"version"`
	RangeMatch    bool      `json:"range_match"`
	LockConflict  bool      `json:"lock_conflict,omitempty"`
}
