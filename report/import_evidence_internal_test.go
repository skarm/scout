package report

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestImportLockEvidence(t *testing.T) {
	digest := sha256.Sum256([]byte("example"))
	local := ImportEvidence{Binding: SourceRef{Path: "src/app.js"}, ModuleSHA256: hex.EncodeToString(digest[:])}
	archive := local
	archive.Binding.Path = "scout-object://child"
	a := &Assessment{Imports: []ImportEvidence{local, archive}}
	var r Analysis
	r.Extraction.Objects = []DerivedObject{{File: File{Path: archive.Binding.Path}}}
	r.Dependencies.Manifests = []DependencyManifest{{Path: "package.json"}}
	r.Dependencies.Declarations = []Dependency{
		{ID: "declaration", Ecosystem: EcosystemNPM, Module: "example", Source: SourceRef{Path: "package.json"}, LockStatus: "matched", LockedID: "entry", LockVersion: "1.2.3"},
		{ID: "entry", Ecosystem: EcosystemNPM, Module: "example", Source: SourceRef{Path: "package-lock.json"}, VersionSemantics: VersionExactLockfile, DeclaredVersion: "1.2.3", IntegrityStatus: "verified"},
	}
	r.linkImports(a)
	if a.Imports[0].Resolution != "verified_lock" || a.Imports[0].Contract != "unverified" || len(a.Imports[1].DeclarationIDs) != 0 {
		t.Fatal(a.Imports)
	}
	r.Dependencies.Declarations[1].IntegrityStatus = "mismatch"
	r.linkImports(a)
	if a.Imports[0].Resolution != "conflict" || len(a.Imports[0].DeclarationIDs) != 1 {
		t.Fatal(a.Imports)
	}
}
