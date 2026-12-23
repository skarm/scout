package report

// FileAccess records a possible call path, without asserting runtime authorization.
type FileAccess struct {
	Requirements      []string    `json:"required_runtime_facts,omitempty"`
	Validations       []PathCheck `json:"path_checks,omitempty"`
	PriorClose        []SourceRef `json:"possible_prior_close,omitempty"`
	DirectoryChanges  []SourceRef `json:"possible_chdir,omitempty"`
	OpenAccess        string      `json:"open_access,omitempty"`
	Sources           []string    `json:"source_parameters,omitempty"`
	Destinations      []string    `json:"destination_parameters,omitempty"`
	Guards            []SourceRef `json:"preceding_checks,omitempty"`
	Descriptor        *SourceRef  `json:"descriptor_origin,omitempty"`
	Access            string      `json:"access,omitempty"`
	Operation         string      `json:"operation"`
	Location          SourceRef   `json:"location"`
	ParameterSHA256   string      `json:"parameter_sha256,omitempty"`
	DestinationSHA256 string      `json:"destination_sha256,omitempty"`
	Via               []SourceRef `json:"via,omitempty"`
}
type StateEffect struct {
	Negated    []bool      `json:"negated,omitempty"`
	Allocation *SourceRef  `json:"allocation,omitempty"`
	Kind       string      `json:"kind"`
	Scope      string      `json:"scope"`
	Operation  string      `json:"operation"`
	Location   SourceRef   `json:"location"`
	Receiver   *SourceRef  `json:"receiver,omitempty"`
	Conditions []SourceRef `json:"conditions,omitempty"`
	Parameters []string    `json:"parameters,omitempty"`
	WholeInput bool        `json:"whole_input,omitempty"`
}
type CapturedBinding struct {
	Use     SourceRef   `json:"use"`
	Initial *SourceRef  `json:"initial,omitempty"`
	Writes  []SourceRef `json:"writes"`
}
type CallRoute struct {
	Via []SourceRef `json:"via"`
}
type TraceCause struct {
	OtherRoutes []CallRoute `json:"other_routes,omitempty"`
	Reason      string      `json:"reason"`
	Location    SourceRef   `json:"location"`
	Via         []SourceRef `json:"via,omitempty"`
}
type Registration struct {
	Causes            []TraceCause  `json:"trace_causes,omitempty"`
	Effects           []StateEffect `json:"effects,omitempty"`
	Kind              string        `json:"kind,omitempty"`
	Wrappers          []SourceRef   `json:"wrappers,omitempty"`
	RemovalConditions []SourceRef   `json:"removal_conditions,omitempty"`
	Target            *SourceRef    `json:"target,omitempty"`
	Conditions        []SourceRef   `json:"throw_conditions,omitempty"`
	FileAccess        []FileAccess  `json:"file_access,omitempty"`
	NameSHA256        string        `json:"name_sha256"`
	Location          SourceRef     `json:"location"`
	Handler           *SourceRef    `json:"handler,omitempty"`
	Input             []SchemaField `json:"input,omitempty"`
	Output            []SchemaField `json:"output,omitempty"`
	ReadOnlyHint      *bool         `json:"read_only_hint,omitempty"`
}
type SchemaField struct {
	NameSHA256 string    `json:"name_sha256"`
	Location   SourceRef `json:"location"`
}

type PathCheck struct {
	Test      SourceRef `json:"test"`
	Argument  int       `json:"argument"`
	Relation  string    `json:"relation"`
	Dominates bool      `json:"dominates"`
}
