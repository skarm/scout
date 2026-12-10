package semantic

import (
	"path"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/artifactpath"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/markdown"
	"github.com/skarm/scout/knowledge"
	"github.com/skarm/scout/report"
	"github.com/skarm/scout/review"
)

const maxSkillIntentReferences = 128

type skillIntentIndex struct {
	files map[toolAddress]string
	roots map[toolAddress]bool
}

func (p *planner) indexSkillIntentPaths(addresses map[string]toolAddress) *skillIntentIndex {
	index := &skillIntentIndex{files: make(map[toolAddress]string, len(addresses)), roots: map[toolAddress]bool{}}
	for name, addr := range addresses {
		if _, existing := index.files[addr]; existing {
			index.files[addr] = ""
		} else {
			index.files[addr] = name
		}

		index.addBoundary(addr)
	}

	for _, plugin := range p.graph.Plugins {
		index.roots[toolAddress{namespace: plugin.Namespace, name: plugin.Root}] = true
	}

	for _, component := range p.graph.Components {
		if component.Kind == report.ComponentSkill && !strings.HasPrefix(component.Path, report.ObjectPathPrefix) {
			index.addBoundary(toolAddress{namespace: artifact.RootNamespace, name: component.Path})
		}
	}

	for _, skipped := range p.extraction.Skipped {
		if skipped.Role == report.DerivedRoleArchiveMember && report.ArchiveMemberExtractor(skipped.ExtractorID) &&
			artifactpath.Validate(skipped.MemberName, 1024, 32) == nil {
			index.addBoundary(toolAddress{namespace: artifact.ArchiveNamespace(skipped.ParentPath), name: skipped.MemberName})
		}
	}

	return index
}

func (index *skillIntentIndex) addBoundary(addr toolAddress) {
	if strings.EqualFold(path.Base(addr.name), artifact.SkillManifest) {
		index.roots[toolAddress{namespace: addr.namespace, name: path.Dir(addr.name)}] = true
	}

	if root, ok := artifact.PluginManifestRoot(addr.name); ok {
		index.roots[toolAddress{namespace: addr.namespace, name: root}] = true
	}
}

func (p *planner) planSkillIntent(c report.Component, address toolAddress, index *skillIntentIndex) {
	f, ok := p.files[c.Path]
	if !ok || f.Metadata().Kind != report.FileKindText || len(f.Content()) > p.options.ChunkBytes {
		p.gap("skill_intent_context_incomplete", c.Path, 0, 0, "", "")
		return
	}

	if len(f.Content()) == 0 {
		return
	}

	req := p.request(knowledge.ModeIntent)
	req.ScopeID = c.ID
	req.Excerpts = p.excerpts(f, 0, len(f.Content()))
	manifestExcerpts := len(req.Excerpts)

	if address.namespace != "" {
		related := p.skillIntentFiles(f, address, index)
		p.appendSkillIntentContext(&req, related, len(f.Content()))
	}

	code := p.add(req)
	if len(req.Excerpts) > manifestExcerpts && (code == "request_byte_limit" || code == "aggregate_request_budget") {
		p.gap("skill_intent_context_"+code, c.Path, 0, len(f.Content()), "", "")

		req.Excerpts = req.Excerpts[:manifestExcerpts]
		code = p.add(req)
	}

	if code != "" {
		p.gap(code, c.Path, 0, len(f.Content()), "", "")
	}
}

func (p *planner) skillIntentFiles(skill artifact.File, address toolAddress, index *skillIntentIndex) []artifact.File {
	text := skill.Content()

	start, ok := document.MarkdownBodyStart(p.ctx, text)
	if !ok {
		p.gap("skill_intent_reference_parse", skill.Metadata().Path, 0, len(text), "", "")
		return nil
	}

	spans, failure := markdown.InlineSpans(p.ctx, text, start)
	if failure != "" {
		p.gap("skill_intent_reference_parse", skill.Metadata().Path, start, len(text), "", "")
		return nil
	}

	root := path.Dir(address.name)
	seen := map[string]bool{}

	var files []artifact.File

	for _, reference := range skillIntentReferences(text, spans) {
		name := skillIntentPath(text, reference)
		if name == "" || seen[name] {
			continue
		}

		addr := toolAddress{namespace: address.namespace, name: path.Join(root, name)}
		if addr == address || !index.withinSkill(root, addr) {
			continue
		}

		file, ok := p.files[index.files[addr]]
		if !skillIntentContent(name, file.Content()) {
			continue
		}

		if len(seen) == maxSkillIntentReferences {
			p.gap("skill_intent_reference_limit", skill.Metadata().Path, reference.start, len(text), "", "")
			break
		}

		seen[name] = true

		if !ok || file.Metadata().Kind != report.FileKindText {
			p.gap("skill_intent_reference_unavailable", skill.Metadata().Path, reference.start, reference.end, "", "")
			continue
		}

		if file.Content() != "" {
			files = append(files, file)
		}
	}

	return files
}

func skillIntentPath(text string, reference skillPathReference) string {
	name := text[reference.pathStart:reference.pathEnd]
	if reference.link {
		name, _, _ = strings.Cut(name, "#")
	}

	name = strings.TrimPrefix(name, "./")
	if strings.ContainsAny(name, " \t\r\n`\\:%?#<>&[]()") || artifactpath.Validate(name, 1024, 32) != nil {
		return ""
	}

	return name
}

func (index *skillIntentIndex) withinSkill(root string, addr toolAddress) bool {
	// The admitted path is a descendant of root. Stop at inner declarations.
	for dir := path.Dir(addr.name); dir != root; dir = path.Dir(dir) {
		if index.roots[toolAddress{namespace: addr.namespace, name: dir}] {
			return false
		}
	}

	return true
}

func skillIntentContent(name, text string) bool {
	kind := contentKind(name, text)
	return kind == "code" || kind == contentConfiguration
}

func (p *planner) appendSkillIntentContext(req *review.Request, files []artifact.File, manifestBytes int) {
	if len(files) == 0 {
		return
	}

	share := skillIntentFileShare(files, p.options.ChunkBytes-manifestBytes)

	for i, file := range files {
		limit := boundaryBefore(file.Content(), min(len(file.Content()), share))
		segments := review.MaxSegments - len(req.Excerpts)
		reserved := len(files) - i - 1
		excerpts := p.excerpts(file, 0, limit)
		excerpts = excerpts[:min(len(excerpts), segments, max(1, segments-reserved))]

		end := 0
		if len(excerpts) > 0 {
			end = excerpts[len(excerpts)-1].ByteEnd
			req.Excerpts = append(req.Excerpts, excerpts...)
		}

		if end < len(file.Content()) {
			p.gap("skill_intent_context_limit", file.Metadata().Path, end, len(file.Content()), "", "")
		}
	}
}

// Account for short files first so a long script can use space they do not need.
func skillIntentFileShare(files []artifact.File, remaining int) int {
	sizes := make([]int, 0, len(files))
	for _, file := range files {
		sizes = append(sizes, len(file.Content()))
	}

	slices.Sort(sizes)

	for i, size := range sizes {
		share := remaining / (len(sizes) - i)
		if size > share {
			return share
		}

		remaining -= size
	}

	return sizes[len(sizes)-1]
}
