package report

// Dependency describes a declaration, NOT a resolved build graph. In go.mod a
// require version is a minimum under MVS; no installed version is inferred.
type Dependency struct {
	RangeParsed     bool   `json:"range_parsed,omitempty"`
	LockVersion     string `json:"lock_version,omitempty"`
	LockFile        string `json:"lock_file,omitempty"`
	LockedID        string `json:"locked_id,omitempty"`
	LockStatus      string `json:"lock_status,omitempty"`
	IntegrityStatus string `json:"integrity_status,omitempty"`

	// ID identifies this declaration for advisory queries and update comparison.
	ID string `json:"id"`
	// Ecosystem identifies the package ecosystem used for exact-coordinate
	// advisory lookup.
	Ecosystem string `json:"ecosystem"`
	// Module is the package or module name as declared in the manifest.
	Module string `json:"module"`
	// DeclaredVersion contains a recognized version or "unresolved".
	DeclaredVersion string `json:"declared_version"`
	// VersionSemantics states how to interpret the declared version expression.
	VersionSemantics string `json:"version_semantics"`
	// Section identifies the manifest section when available.
	Section string `json:"section,omitempty"`
	// DeclarationSHA256 compares decoded specifications without publishing URLs.
	DeclarationSHA256 string `json:"declaration_sha256,omitempty"`
	// Directness is direct, indirect or unknown for npm lock entries.
	// Older reports and other formats omit it.
	Directness string `json:"directness,omitempty"`
	// NPMParentID links one shortest known npm lockfile path to a direct declaration.
	// An empty value on an indirect declaration means no path was established.
	NPMParentID string `json:"npm_parent_id,omitempty"`
	// Indirect is true for known indirect dependencies.
	Indirect bool `json:"indirect"`
	// Replacement classifies a declared dependency replacement.
	Replacement string `json:"replacement"`
	// ReplacementModule names the replacement module when declared.
	ReplacementModule string `json:"replacement_module,omitempty"`
	// ReplacementVersion retains the declared replacement version when present.
	ReplacementVersion string `json:"replacement_version,omitempty"`
	// Source binds the declaration to its captured manifest bytes and source span.
	Source SourceRef `json:"source"`
	// ReplacementSource identifies the replacement declaration's source span.
	ReplacementSource *SourceRef `json:"replacement_source,omitempty"`
}

// DependencyManifest records the parser and declaration inventory status for
// one manifest.
type DependencyManifest struct {
	// Path is the captured manifest's inventory path.
	Path string `json:"path"`
	// Status records whether declaration inventory completed, was limited or
	// failed.
	Status string `json:"status"`
	// Parser identifies the manifest parser.
	Parser string `json:"parser"`
	// ParserVersion records the parser revision used for this result.
	ParserVersion string `json:"parser_version"`
}

// DependencyReport records declared dependencies, without resolving a build or
// installation graph.
type DependencyReport struct {
	// Scope describes the captured declaration inventory covered by this report.
	Scope string `json:"scope"`
	// Manifests records parser identity and inventory status for each selected
	// manifest.
	Manifests []DependencyManifest `json:"manifests"`
	// Declarations records captured dependency declarations.
	Declarations []Dependency `json:"declarations"`
	// Limitations lists declared boundaries that prevent interpreting the result
	// as exhaustive analysis.
	Limitations []string `json:"limitations"`
}

// InventoryComplete reports whether the manifest's supported declaration
// inventory finished. It does not attest installation or complete ecosystem semantics.
func (m DependencyManifest) InventoryComplete() bool {
	switch m.Status {
	case OutcomeCompleted, UnitParsedLimited:
		return true
	default:
		return false
	}
}
