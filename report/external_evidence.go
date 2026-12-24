package report

import "slices"

// RemoteServer links operator declarations by exact identity, without attesting live behavior.
type RemoteServer struct {
	Provenance         *SnapshotProvenance `json:"provenance,omitempty"`
	ToolsSHA256        string              `json:"tools_sha256,omitempty"`
	CapabilitiesSHA256 string              `json:"capabilities_sha256,omitempty"`
	Source             SourceRef           `json:"source"`
	URLSHA256          string              `json:"url_sha256"`
	Snapshot           *SourceRef          `json:"snapshot,omitempty"`
	Tools              int                 `json:"tools"`
	Catalogs           []CatalogEvidence   `json:"catalogs,omitempty"`
}
type CatalogPage struct {
	Source           SourceRef `json:"source"`
	CursorSHA256     string    `json:"cursor_sha256,omitempty"`
	NextCursorSHA256 string    `json:"next_cursor_sha256,omitempty"`
	Entries          int       `json:"entries"`
}

// CatalogEvidence describes one complete, unambiguous chain. The content
// digest covers the ordered entries independently of pagination.
type CatalogEvidence struct {
	SnapshotSHA256 string        `json:"snapshot_sha256"`
	ContentSHA256  string        `json:"content_sha256"`
	Pages          []CatalogPage `json:"pages"`
	Method         string        `json:"method"`
	Source         SourceRef     `json:"source"`
	Entries        int           `json:"entries"`
}
type ExternalEvidence struct {
	Closure    string             `json:"literal_closure"`
	Advisories string             `json:"advisories"`
	Semantic   string             `json:"semantic"`
	Manifests  []ManifestEvidence `json:"manifests,omitempty"`
}

type ManifestEvidence struct {
	Path            string `json:"path"`
	Inventory       bool   `json:"inventory"`
	Declarations    int    `json:"declarations"`
	LinkedLocks     int    `json:"linked_locks"`
	Indirect        int    `json:"indirect"`
	AdvisoryAnswers int    `json:"advisory_answers"`
}

// SummarizeEvidence keeps optional service outcomes separate from scanner execution.
func (r *Analysis) SummarizeEvidence() {
	a := r.Coverage.Assessment
	if a == nil {
		return
	}

	state := func(name string, ran bool, status Completeness) string {
		if slices.Contains(a.Disabled, name) {
			return "disabled"
		}

		if !ran || status == "" {
			return "unavailable"
		}

		return string(status)
	}

	closure := Partial
	if r.External != nil && r.External.Complete {
		closure = Complete
	}

	e := &ExternalEvidence{
		Closure:    state("external_closure", r.External != nil, closure),
		Advisories: state("vulnerabilities", r.Vulnerabilities.Enabled, r.Vulnerabilities.Completeness),
		Semantic:   state("semantic", r.Semantic.Enabled, r.Semantic.Completeness),
	}
	a.Evidence = e
	r.linkImports(a)
	a.Obligations = a.summarizeObligations()

	byPath := map[string]int{}
	for _, m := range r.Dependencies.Manifests {
		byPath[m.Path] = len(e.Manifests)
		e.Manifests = append(e.Manifests, ManifestEvidence{Path: m.Path, Inventory: m.InventoryComplete()})
	}

	answered := map[string]bool{}

	for _, q := range r.Vulnerabilities.Queries {
		if q.DependencyID != "" && AdvisoryQueryComplete(q.Status) {
			answered[q.DependencyID] = true
		}
	}

	for _, d := range r.Dependencies.Declarations {
		i, ok := byPath[d.Source.Path]
		if !ok {
			continue
		}

		m := &e.Manifests[i]

		m.Declarations++
		if d.LockedID != "" {
			m.LinkedLocks++
		}

		if d.Indirect || d.Directness == "indirect" {
			m.Indirect++
		}

		if answered[d.ID] || answered[d.LockedID] {
			m.AdvisoryAnswers++
		}
	}
}
