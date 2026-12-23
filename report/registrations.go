package report

// Registration describes a source declaration. Runtime availability is unknown.
type Registration struct {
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
