package report

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
)

// ImportEvidence links a lexical import to manifest candidates, not to an
// installed implementation. A lock or integrity check cannot prove effects.
type ImportEvidence struct {
	Binding         SourceRef   `json:"binding"`
	ModuleSHA256    string      `json:"module_sha256"`
	SpecifierSHA256 string      `json:"specifier_sha256"`
	Uses            []SourceRef `json:"uses"`
	Omitted         int         `json:"omitted,omitempty"`
	DeclarationIDs  []string    `json:"declaration_ids,omitempty"`
	Resolution      string      `json:"resolution"`
	Contract        string      `json:"contract"`
}

func (r *Analysis) linkImports(a *Assessment) {
	if len(a.Imports) == 0 {
		return
	}

	derived := map[string]bool{}
	for _, o := range r.Extraction.Objects {
		derived[o.File.Path] = true
	}

	locks := map[string]Dependency{}
	owners := map[string]bool{}
	byKey := map[[2]string][]Dependency{}

	for _, m := range r.Dependencies.Manifests {
		if path.Base(m.Path) == "package.json" {
			owners[path.Dir(m.Path)] = true
		}
	}

	for _, d := range r.Dependencies.Declarations {
		if d.Ecosystem == EcosystemNPM && d.VersionSemantics == VersionExactLockfile && d.ID != "" {
			locks[d.ID] = d
		}

		if d.Ecosystem != EcosystemNPM || path.Base(d.Source.Path) != "package.json" || d.Indirect {
			continue
		}

		sum := sha256.Sum256([]byte(d.Module))
		key := [2]string{path.Dir(d.Source.Path), hex.EncodeToString(sum[:])}
		byKey[key] = append(byKey[key], d)
	}

	for i := range a.Imports {
		e := &a.Imports[i]
		e.DeclarationIDs = nil
		e.Contract = "unverified"
		e.Resolution = "unlinked"

		if derived[e.Binding.Path] {
			continue
		}

		dir := path.Dir(e.Binding.Path)
		for !owners[dir] && dir != path.Dir(dir) {
			dir = path.Dir(dir)
		}

		candidates := byKey[[2]string{dir, e.ModuleSHA256}]
		for _, d := range candidates {
			e.DeclarationIDs = append(e.DeclarationIDs, d.ID)
		}

		if len(candidates) > 1 {
			e.Resolution = "ambiguous"
		} else if len(candidates) == 1 {
			e.Resolution = importResolution(candidates[0], locks[candidates[0].LockedID])
		}
	}
}

func importResolution(d, locked Dependency) string {
	switch {
	case d.LockStatus == "conflict" || d.IntegrityStatus == "mismatch":
		return "conflict"
	case d.LockedID != "" && d.LockVersion != "" && d.LockStatus == "matched" && locked.ID == d.LockedID && locked.DeclaredVersion == d.LockVersion:
		if locked.IntegrityStatus == "mismatch" {
			return "conflict"
		}

		if locked.IntegrityStatus == "verified" {
			return "verified_lock"
		}

		return "linked_lock"
	case d.VersionSemantics == VersionExactDeclaration:
		return "exact_declaration"
	default:
		return "unresolved_version"
	}
}
