package bundle

import (
	"path"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/report"
)

type archiveIndex struct {
	addresses map[string]document.Address
	byAddress map[document.Address]report.CapturedArchive
}

func (p *PythonEffects) indexArchives(b *bundleAnalysis, extraction report.ExtractionReport) {
	if p == nil {
		return
	}

	compressed := gzipParents(extraction)

	members, skipped := memberCounts(extraction)
	for _, step := range extraction.Steps {
		if !report.ArchiveMemberExtractor(step.ExtractorID) {
			continue
		}

		name := step.ParentPath

		layer := compressed[name]
		if layer.ParentPath != "" && step.ExtractorID == report.ExtractorTar {
			name = layer.ParentPath
		}

		doc, ok := b.docs[name]

		addr, present := b.addresses[name]
		if !ok || !present {
			continue
		}

		m := doc.Artifact().Metadata()
		if m.Status != report.CaptureCaptured || m.SHA256 == "" {
			continue
		}

		candidate := report.CapturedArchive{Path: m.Path, SHA256: m.SHA256, Extractor: step.ExtractorID, Extraction: step.Status, Members: members[step.ParentPath], Skipped: skipped[step.ParentPath]}
		if name != step.ParentPath {
			if layer.ParentSHA256 != m.SHA256 {
				continue
			}

			candidate.DecodedSHA256 = layer.File.SHA256
		}

		if p.archives == nil {
			p.archives = &archiveIndex{b.addresses, map[document.Address]report.CapturedArchive{}}
		}

		index := p.archives.byAddress
		if _, duplicate := index[addr]; duplicate {
			index[addr] = report.CapturedArchive{}
			continue
		}

		index[addr] = candidate
	}
}

func memberCounts(extraction report.ExtractionReport) (map[string]int, map[string]int) {
	members, skipped := map[string]int{}, map[string]int{}

	for _, obj := range extraction.Objects {
		if obj.Role == report.DerivedRoleArchiveMember {
			members[obj.ParentPath]++
		}
	}

	for _, skip := range extraction.Skipped {
		if skip.Role == report.DerivedRoleArchiveMember {
			skipped[skip.ParentPath]++
		}
	}

	return members, skipped
}

// A concatenated gzip stream cannot be identified by one of its members.
func gzipParents(extraction report.ExtractionReport) map[string]report.DerivedObject {
	complete := map[string]bool{}

	for _, step := range extraction.Steps {
		if step.ExtractorID == "gzip" && step.Status == report.OutcomeCompleted {
			complete[step.ParentPath] = true
		}
	}

	counts := map[string]int{}

	for _, obj := range extraction.Objects {
		if obj.ExtractorID == "gzip" && obj.Role == "decoded" {
			counts[obj.ParentPath]++
		}
	}

	parents := map[string]report.DerivedObject{}

	for _, obj := range extraction.Objects {
		if complete[obj.ParentPath] && counts[obj.ParentPath] == 1 && obj.ExtractorID == "gzip" && obj.Role == "decoded" && obj.File.Status == report.CaptureCaptured && obj.File.SHA256 != "" {
			parents[obj.File.Path] = obj
		}
	}

	return parents
}

func archiveLiteral(kind string, n *bundleNode, args []bundleValue) (name, mode string) {
	key := "file"
	if kind == "tarfile.open" {
		key = "name"
	}

	for i, k := range n.argumentNames {
		if k == "*" || i >= len(args) {
			return "", ""
		}

		a := args[i]
		switch {
		case i == 0 && k == "" || k == key:
			if !a.known || a.secret != nil || a.remote != nil || name != "" || a.text == "" {
				return "", ""
			}

			name = a.text
		case i == 1 && k == "" || k == "mode":
			if !a.known || mode != "" || a.text == "" {
				return "", ""
			}

			mode = a.text
		case k == "fileobj" || kind == "tarfile.open" && k == "" && i == 2:
			return "", ""
		}
	}

	if path.IsAbs(name) || strings.ContainsAny(name, "\\:\x00") || strings.HasSuffix(name, "/") {
		return "", ""
	}

	return name, mode
}

func archiveMode(c report.CapturedArchive, mode string) bool {
	if mode == "" || mode == "r" {
		return true
	}

	if c.Extractor != report.ExtractorTar {
		return false
	}

	switch mode {
	case "r:*", "r|*":
		return true
	case "r:", "r|":
		return c.DecodedSHA256 == ""
	case "r:gz", "r|gz":
		return c.DecodedSHA256 != ""
	}

	return false
}

func (p *PythonEffects) matchArchive(op *report.PythonOperation, n *bundleNode, args []bundleValue) {
	if p.archives == nil || op.Kind != "zipfile.ZipFile" && op.Kind != "tarfile.open" {
		return
	}

	name, mode := archiveLiteral(op.Kind, n, args)

	addr, ok := p.archives.addresses[op.Location.Path]
	if !ok || name == "" {
		return
	}

	dir := path.Dir(addr.Name)

	for _, base := range []string{"namespace_root", "script_directory"} {
		relative := path.Clean(name)

		if base == "script_directory" {
			if dir == "." {
				continue
			}

			relative = path.Join(dir, name)
		}

		if relative == ".." || strings.HasPrefix(relative, "../") {
			continue
		}

		candidate := p.archives.byAddress[document.Address{Namespace: addr.Namespace, Name: relative}]
		if candidate.Path == "" || !archiveMode(candidate, mode) || (op.Kind == "tarfile.open") != (candidate.Extractor == report.ExtractorTar) {
			continue
		}

		candidate.Base = base
		if slices.Contains(op.ArchiveCandidates, candidate) {
			continue
		}

		if len(op.ArchiveCandidates) >= 16 {
			p.limited = true
			return
		}

		op.ArchiveCandidates = append(op.ArchiveCandidates, candidate)
	}
}
