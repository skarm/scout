package report

// FileAccess records a possible call path, without asserting runtime authorization.
type FileAccess struct {
	Operation   string      `json:"operation"`
	Location    SourceRef   `json:"location"`
	Parameter   string      `json:"parameter,omitempty"`
	Destination string      `json:"destination,omitempty"`
	Via         []SourceRef `json:"via,omitempty"`
}
type Registration struct {
	Conditions   []SourceRef   `json:"throw_conditions,omitempty"`
	FileAccess   []FileAccess  `json:"file_access,omitempty"`
	Name         string        `json:"name"`
	Location     SourceRef     `json:"location"`
	Handler      *SourceRef    `json:"handler,omitempty"`
	Input        []SchemaField `json:"input,omitempty"`
	Output       []SchemaField `json:"output,omitempty"`
	ReadOnlyHint *bool         `json:"read_only_hint,omitempty"`
}
type SchemaField struct {
	Name     string    `json:"name"`
	Location SourceRef `json:"location"`
}
