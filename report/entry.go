package report

// ProjectInputs identifies the supplied project files used to infer a
// source candidate. A matching input set does not attest a compiled output.
type ProjectInputs struct {
	ManifestSHA256 string        `json:"manifest_sha256"`
	SourceSHA256   string        `json:"source_sha256"`
	Inputs         []ConfigInput `json:"inputs"`
	Unresolved     bool          `json:"unresolved,omitempty"`
}

// ConfigInput retains the order of captured extends declarations. References
// do not contribute compiler options and are not inheritance edges.
type ConfigInput struct {
	Path       string   `json:"path"`
	SHA256     string   `json:"sha256"`
	Extends    []string `json:"extends,omitempty"`
	Unresolved bool     `json:"unresolved,omitempty"`
}

type SourceCandidate struct {
	Project  *ProjectInputs `json:"project,omitempty"`
	Manifest string         `json:"manifest"`
	Config   string         `json:"config"`
	Source   string         `json:"source"`
	Field    string         `json:"field"`
	Start    int            `json:"byte_start"`
	End      int            `json:"byte_end"`
}
