package report

import "strings"

// Obligations describes retained gaps. Execution status remains on Coverage,
// resolved observations on Dimensions and unselected checks on Disabled.
// Counts include omitted gaps, which cannot be assigned to a retained group.
type Obligations struct {
	Total        int           `json:"total"`
	Review       int           `json:"review"`
	Groups       []GapGroup    `json:"groups,omitempty"`
	SharedCauses []SharedCause `json:"shared_causes,omitempty"`
}

// GapGroup records zero-based offsets into Assessment.Gaps, preserving each location.
type GapGroup struct {
	Kind       string `json:"kind"`
	Area       string `json:"area"`
	Reason     string `json:"reason"`
	Check      string `json:"check,omitempty"`
	Review     bool   `json:"review,omitempty"`
	GapIndexes []int  `json:"gap_indexes"`
}

// SharedCause links all routes through the corresponding registrations.
type SharedCause struct {
	Reason     string           `json:"reason"`
	Location   SourceRef        `json:"location"`
	References []CauseReference `json:"references"`
}
type CauseReference struct {
	Collection   string `json:"collection"`
	Registration int    `json:"registration_index"`
	Cause        int    `json:"cause_index"`
}

func obligationKind(g AnalysisGap) string {
	switch g.Reason {
	case "runtime_roots_and_permissions", "process_runtime_unknown", "remote_behavior_unknown":
		return "runtime"
	case "archive_members_unknown", "unresolved_version", "lock_missing", "catalog_unresolved", "catalog_page_missing":
		return "external_evidence"
	case "process_effects_unknown", "unresolved_path_flow", "unresolved_file_effect", "ambiguous_binding", "unresolved_call_effect", "binding_flow_unknown", "dynamic_endpoint", "dynamic_entrypoint", "unresolved_export_target":
		return "static"
	}

	if strings.HasSuffix(g.Reason, "_not_captured") || g.Area == "capture" {
		return "external_evidence"
	}

	if strings.HasSuffix(g.Reason, "_limit") || g.Area == "syntax" || g.Area == "extraction" || g.Area == "rules" || g.Area == "services" {
		return "execution"
	}

	if g.Area == "remote_mcp" || g.Reason == "dependency_conflict" || g.Reason == "installed_version_conflict" {
		return "static"
	}

	return "unclassified"
}

func (a *Assessment) summarizeObligations() *Obligations {
	type key struct {
		area, reason, check string
		review              bool
	}

	o := &Obligations{Total: len(a.Gaps) + a.Omitted, Review: a.OmittedReview}
	byKey := map[key]int{}

	for i, g := range a.Gaps {
		if g.Review {
			o.Review++
		}

		k := key{g.Area, g.Reason, g.Check, g.Review}

		j, ok := byKey[k]
		if !ok {
			j = len(o.Groups)
			byKey[k] = j

			o.Groups = append(o.Groups, GapGroup{Kind: obligationKind(g), Area: g.Area, Reason: g.Reason, Check: g.Check, Review: g.Review})
		}

		o.Groups[j].GapIndexes = append(o.Groups[j].GapIndexes, i)
	}

	o.SharedCauses = sharedCauses(a)

	return o
}

func sharedCauses(a *Assessment) []SharedCause {
	type key struct {
		reason   string
		location SourceRef
	}

	byKey := map[key]int{}

	var groups []SharedCause

	collect := func(collection string, registrations []Registration) {
		for i, r := range registrations {
			for j, c := range r.Causes {
				k := key{c.Reason, c.Location}

				index, ok := byKey[k]
				if !ok {
					index = len(groups)
					byKey[k] = index

					groups = append(groups, SharedCause{Reason: c.Reason, Location: c.Location})
				}

				groups[index].References = append(groups[index].References, CauseReference{collection, i, j})
			}
		}
	}
	collect("registrations", a.Registrations)
	collect("mcp_endpoints", a.Endpoints)

	var shared []SharedCause

	for _, g := range groups {
		if len(g.References) > 1 {
			shared = append(shared, g)
		}
	}

	return shared
}
