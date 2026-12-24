package report

// HostDeclaration describes captured configuration, independent of host loading.
type HostDeclaration struct {
	UserInvocable   *bool           `json:"user_invocable,omitempty"`
	ModelInvocable  *bool           `json:"model_invocable,omitempty"`
	Scope           string          `json:"scope,omitempty"`
	Activation      string          `json:"activation,omitempty"`
	Host            string          `json:"host"`
	Kind            string          `json:"kind"`
	Path            string          `json:"path"`
	Skill           string          `json:"skill,omitempty"`
	PatternOverlaps []string        `json:"pattern_overlaps,omitempty"`
	Fields          []MetadataField `json:"fields,omitempty"`
	Tools           []string        `json:"declared_capabilities,omitempty"`
	Matches         []string        `json:"captured_matches,omitempty"`
	Overlaps        []string        `json:"overlaps,omitempty"`
	Resources       []HostResource  `json:"resources,omitempty"`
	SelfMatch       bool            `json:"self_match,omitempty"`
	Subagent        bool            `json:"subagent,omitempty"`
}
type HostResource struct {
	Status   string    `json:"status,omitempty"`
	Context  string    `json:"context,omitempty"`
	CodeUse  bool      `json:"code_use,omitempty"`
	Kind     string    `json:"kind"`
	Source   SourceRef `json:"source"`
	Captured string    `json:"captured,omitempty"`
}
