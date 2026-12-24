package report

// FileAccess records a possible call path, without asserting runtime authorization.
type FileAccess struct {
	Recovery         []SourceRef `json:"catch_clauses,omitempty"`
	Cleanup          []SourceRef `json:"finally_clauses,omitempty"`
	WholeSource      bool        `json:"whole_source_input,omitempty"`
	WholeDestination bool        `json:"whole_destination_input,omitempty"`
	Conditions       []SourceRef `json:"conditions,omitempty"`
	Negated          []bool      `json:"negated,omitempty"`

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
	Index      *SourceRef  `json:"index,omitempty"`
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

// CapturedState identifies a possible assignment in a closure. Branches
// describe syntax, without asserting a particular event order.
type CapturedState struct {
	Value      SourceRef   `json:"value"`
	Branches   []SourceRef `json:"branches,omitempty"`
	Else       []bool      `json:"else,omitempty"`
	Kind       string      `json:"kind"`
	EmptyArray bool        `json:"empty_array,omitempty"`
}
type CapturedBinding struct {
	States  []CapturedState `json:"states,omitempty"`
	Use     SourceRef       `json:"use"`
	Initial *SourceRef      `json:"initial,omitempty"`
	Writes  []SourceRef     `json:"writes"`
}
type CallRoute struct {
	Via []SourceRef `json:"via"`
}

// OperandLink records syntax or a possible lexical definition. It does not
// prove that the callee actually returns the value consumed at runtime.
type OperandLink struct {
	Access   int    `json:"access_index"`
	Role     string `json:"role"`
	Relation string `json:"relation"`
}
type TraceCause struct {
	Links    []OperandLink `json:"operand_links,omitempty"`
	Unknowns []string      `json:"unknowns,omitempty"`

	// FileArguments indexes accesses whose argument expressions contain this call.
	// Missing links do not rule out indirect dependencies.
	FileArguments []int `json:"file_arguments,omitempty"`

	OtherRoutes []CallRoute `json:"other_routes,omitempty"`
	Reason      string      `json:"reason"`
	Location    SourceRef   `json:"location"`
	Via         []SourceRef `json:"via,omitempty"`
}
type BranchContext struct {
	Conditions []SourceRef `json:"conditions,omitempty"`
	Negated    []bool      `json:"negated,omitempty"`
}
type CollectionCall struct {
	OtherContexts []BranchContext `json:"other_contexts,omitempty"`
	Location      SourceRef       `json:"location"`
	Receiver      SourceRef       `json:"receiver"`
	Operation     string          `json:"operation"`
	Parameters    []string        `json:"parameters,omitempty"`
	WholeInput    bool            `json:"whole_input,omitempty"`
	Conditions    []SourceRef     `json:"conditions,omitempty"`
	Negated       []bool          `json:"negated,omitempty"`
}

// ParseEvidence records a safeParse call and a test of its success property.
// The branch labels describe control flow, not a verified schema contract.
type ParseEvidence struct {
	PossiblyModified bool       `json:"possibly_modified,omitempty"`
	Location         SourceRef  `json:"location"`
	Schema           SourceRef  `json:"schema"`
	Value            SourceRef  `json:"value"`
	Test             SourceRef  `json:"test"`
	Success          *SourceRef `json:"success,omitempty"`
	Error            *SourceRef `json:"error,omitempty"`
}
type Registration struct {
	Parses            []ParseEvidence  `json:"parse_evidence,omitempty"`
	CollectionCalls   []CollectionCall `json:"collection_calls,omitempty"`
	Causes            []TraceCause     `json:"trace_causes,omitempty"`
	Effects           []StateEffect    `json:"effects,omitempty"`
	Kind              string           `json:"kind,omitempty"`
	Wrappers          []SourceRef      `json:"wrappers,omitempty"`
	RemovalConditions []SourceRef      `json:"removal_conditions,omitempty"`
	Target            *SourceRef       `json:"target,omitempty"`
	Conditions        []SourceRef      `json:"throw_conditions,omitempty"`
	FileAccess        []FileAccess     `json:"file_access,omitempty"`
	NameSHA256        string           `json:"name_sha256"`
	Location          SourceRef        `json:"location"`
	Handler           *SourceRef       `json:"handler,omitempty"`
	Input             []SchemaField    `json:"input,omitempty"`
	Output            []SchemaField    `json:"output,omitempty"`
	ReadOnlyHint      *bool            `json:"read_only_hint,omitempty"`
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
