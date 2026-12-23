package metadata

import (
	"context"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/markdown"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/internal/textmatch"
	"github.com/skarm/scout/report"
)

type hostIndex struct {
	excluded  map[string]string
	patterns  map[string][]string
	requested string
	ctx       context.Context
	a         *report.Assessment
	files     map[document.Address]string
	addresses map[string]document.Address
	docs      []document.File
	left      int
}
type hostFile struct {
	contexts  []markdown.Context
	remaining int
	*hostIndex
	d    document.File
	addr document.Address
	root string
	decl report.HostDeclaration
}

func HostDeclarations(ctx context.Context, docs []document.File, addresses map[string]document.Address, a *report.Assessment, requested string, inventory []report.File) {
	h := hostIndex{patterns: map[string][]string{}, requested: requested, ctx: ctx, a: a, files: map[document.Address]string{}, addresses: addresses, docs: docs, left: 1 << 18, excluded: map[string]string{}}

	for _, m := range inventory {
		if m.Status != report.CaptureCaptured {
			h.excluded[m.Path] = m.Status
			if m.Reason == report.CaptureOperatorExcluded {
				h.excluded[m.Path] = "excluded"
			}
		}
	}

	for _, d := range docs {
		m := d.Artifact().Metadata()
		if addr, ok := addresses[m.Path]; ok && m.Status == report.CaptureCaptured {
			h.files[addr] = m.Path
		}
	}

	for _, d := range docs {
		if ctx.Err() != nil {
			return
		}

		m := d.Artifact().Metadata()

		addr, ok := addresses[m.Path]
		if !ok || m.Status != report.CaptureCaptured {
			continue
		}

		f := hostFile{hostIndex: &h, d: d, addr: addr, root: path.Dir(addr.Name), decl: report.HostDeclaration{Path: m.Path, Host: report.HostCopilotCLI}}
		if !f.classify() {
			continue
		}

		if len(a.Hosts) >= maxMetadataRecords || h.left <= 0 {
			f.gap("host_limit", true)
			return
		}

		f.collect()

		if f.decl.Kind == "instructions" || f.decl.Kind == "agent" {
			f.decl.Activation = "host_dependent"
			if f.decl.Kind == "instructions" {
				f.decl.Scope = "captured_paths"
			}
		}

		a.Hosts = append(a.Hosts, f.decl)
	}
}

func (f *hostFile) classify() bool {
	name := strings.ToLower(path.Base(f.addr.Name))
	switch {
	case strings.HasSuffix(name, ".instructions.md"):
		f.decl.Kind = "instructions"
	case strings.HasSuffix(name, ".agent.md"):
		f.decl.Kind = "agent"
	case name == "openai.yaml" && path.Base(f.root) == "agents":
		f.root = path.Dir(f.root)
		f.decl.Kind = "interface"
		f.decl.Host = report.HostCodex
	case name == "skill.md":
		f.decl.Kind = "skill"

		f.decl.Host = report.HostAgentSkills
		if f.requested != "" && f.requested != report.HostAuto {
			f.decl.Host = f.requested
		}
	default:
		return false
	}

	return true
}

func (f *hostFile) gap(reason string, review bool) {
	f.a.Missing(report.AnalysisGap{Area: "host", Check: f.decl.Kind, Path: f.decl.Path, Reason: reason, Review: review})
}

func (f *hostFile) collect() {
	if f.decl.Kind == "interface" {
		f.decl.Skill = f.files[document.Address{Namespace: f.addr.Namespace, Name: path.Join(f.root, "SKILL.md")}]
		if f.decl.Skill == "" {
			f.gap("skill_not_captured", false)
		}
	}

	if f.decl.Kind == "skill" {
		f.resources()
	}

	for _, u := range f.d.Units() {
		if f.decl.Kind == "interface" && u.Origin != "file" || f.decl.Kind != "interface" && u.Origin != "frontmatter" {
			continue
		}

		t, ok := u.Tree.(parse.JSONTree)
		if !ok || t.Root == nil || t.Root.Kind != jsonconfig.KindObject {
			continue
		}

		f.fields(u, t.Root, "")
		f.a.Observe("host", true)

		return
	}

	f.gap("declarations_unavailable", false)
}

func (f *hostFile) ref(at source.Span) report.SourceRef {
	m := f.d.Artifact().Metadata()
	return report.SourceRef{Path: m.Path, SHA256: m.SHA256, ByteStart: at.Start, ByteEnd: at.End, SpanSHA256: artifact.Hash([]byte(f.d.Artifact().Content()[at.Start:at.End]))}
}

func (f *hostFile) fields(u document.Unit, root *jsonconfig.Node, prefix string) {
	for _, m := range root.Members {
		if f.ctx.Err() != nil {
			return
		}

		key := prefix + m.Key

		v := m.Value
		if f.decl.Kind == "interface" && prefix == "" && (key == "interface" || key == "policy" || key == "dependencies") {
			if v.Kind != jsonconfig.KindObject {
				f.gap("invalid_mapping", true)
				continue
			}

			f.fields(u, v, key+".")

			continue
		}

		if f.decl.Kind == "interface" && prefix == "" {
			if strings.Contains(key, ".") {
				f.gap("literal_dotted_field", true)
			}

			continue
		}

		if !f.accepts(key) {
			continue
		}

		span, err := u.View.Original(v.Span)
		if err != nil {
			f.gap("source_mapping", true)
			continue
		}

		field := report.MetadataField{Name: key, Kind: v.Kind, Source: f.ref(span), ValueSHA256: canonicalHash(v)}
		f.interpret(&field, v)
		f.decl.Fields = append(f.decl.Fields, field)
	}
}

func (f *hostFile) accepts(key string) bool {
	switch f.decl.Kind {
	case "interface":
		return slices.Contains([]string{"interface.display_name", "interface.short_description", "interface.icon_small", "interface.icon_large", "interface.default_prompt", "interface.brand_color", "policy.allow_implicit_invocation", "dependencies.tools"}, key)
	case "instructions":
		return key == "applyTo" || key == "description"
	case "agent":
		return slices.Contains([]string{"name", "description", "argument-hint", "tools", "mode", "model", "user-invocable", "disable-model-invocation", "permissions"}, key)
	default:
		return slices.Contains([]string{"name", "description", "allowed-tools", "disallowed-tools", "permissions", "user-invocable", "disable-model-invocation"}, key)
	}
}

func (f *hostFile) interpret(field *report.MetadataField, v *jsonconfig.Node) {
	switch field.Name {
	case "user-invocable", "disable-model-invocation", "policy.allow_implicit_invocation":
		if v.Kind != jsonconfig.KindBool {
			f.gap("invocation_type", true)
			return
		}

		flag := v.Bool
		if field.Name == "user-invocable" {
			f.decl.UserInvocable = &flag
			return
		}

		if field.Name == "disable-model-invocation" {
			flag = !flag
		}

		f.decl.ModelInvocable = &flag
	case "applyTo":
		f.match(v)
	case "mode":
		if v.Kind != jsonconfig.KindString {
			f.gap("mode_type", true)
			return
		}

		f.decl.Subagent = v.String == "subagent"
	case "tools", "allowed-tools", "disallowed-tools", "permissions":
		collectListItems(v, field)

		if field.Name == "tools" && v.Kind != jsonconfig.KindArray {
			f.gap("tools_type", true)
			return
		}

		if field.Name == "tools" || field.Name == "allowed-tools" && f.decl.Host == report.HostClaudeCode {
			f.tools(v)
		}
	case "interface.icon_small", "interface.icon_large":
		if v.Kind != jsonconfig.KindString {
			f.gap("icon_type", false)
			return
		}

		f.resource(field.Name, v.String, field.Source)
	case "dependencies.tools":
		f.gap("dependency_activation_unknown", true)
	default:
		if v.Kind != jsonconfig.KindString {
			f.gap("field_type", false)
		}
	}
}

func (f *hostFile) tools(v *jsonconfig.Node) {
	items := v.Elements
	if v.Kind == jsonconfig.KindString {
		items = []*jsonconfig.Node{v}
	} else if v.Kind != jsonconfig.KindArray {
		f.gap("tools_type", true)
		return
	}

	for _, item := range items {
		name := strings.ToLower(strings.TrimSpace(item.String))
		if f.decl.Host == report.HostClaudeCode {
			switch name {
			case "bash", "read", "write", "edit", "glob", "grep", "webfetch", "websearch", "task":
				f.decl.Tools = append(f.decl.Tools, name)
			default:
				f.gap("tool_semantics_unknown", true)
			}

			continue
		}

		switch name {
		case "read", "edit", "search", "execute", "web", "agent", "todo", "*":
			f.decl.Tools = append(f.decl.Tools, name)
		default:
			f.gap("tool_semantics_unknown", true)
		}
	}
}

func (f *hostFile) resource(kind, name string, ref report.SourceRef) {
	r := report.HostResource{Kind: kind, Source: ref}

	if name != "" && !path.IsAbs(name) && !strings.Contains(name, "\\") && path.Clean(name) != ".." && !strings.HasPrefix(path.Clean(name), "../") {
		addr := document.Address{Namespace: f.addr.Namespace, Name: path.Join(f.root, name)}

		r.Captured = f.files[addr]
		if addr.Namespace == artifact.RootNamespace {
			r.Status = f.excluded[addr.Name]
		}
	}

	if f.decl.Kind == "skill" {
		f.classifyResource(&r, name)
	}

	if r.Captured != "" {
		r.Status = report.CaptureCaptured
	} else if r.Status == "illustration" {
		f.a.Observe("host", false)
	} else {
		reason := "resource_not_captured"
		if r.Kind == "example_reference" {
			reason = "example_not_captured"
		}

		if r.Status == "excluded" {
			reason = "resource_excluded"
		}

		if r.Status == "" {
			r.Status = "not_captured"
		}

		f.a.Missing(report.AnalysisGap{Area: "host", Check: f.decl.Kind, Path: f.decl.Path, Start: ref.ByteStart, End: ref.ByteEnd, Reason: reason})
	}

	f.decl.Resources = append(f.decl.Resources, r)
}

func (f *hostFile) resources() {
	f.contexts = f.d.MarkdownContexts()
	f.remaining = 1 << 20
	raw := f.d.Artifact().Content()

	re := regexp.MustCompile(`(?:^|[[:space:](\x60'"])(?:<[^<>\s]+>/|\./)?((?:scripts|references|assets)/[[:alnum:]_./-]+)`)
	for i, m := range re.FindAllStringSubmatchIndex(raw, 257) {
		if i >= 256 {
			f.gap("resource_limit", true)
			return
		}

		name := strings.TrimRight(raw[m[2]:m[3]], ".")
		if path.Ext(name) == "" {
			continue
		}

		f.resource(resourceContext(raw, m[2], m[2]+len(name)), name, f.ref(source.Span{Start: m[2], End: m[2] + len(name)}))
	}
}

func (f *hostFile) match(v *jsonconfig.Node) {
	if v.Kind != jsonconfig.KindString || len(v.String) > 2048 {
		f.gap("unsupported_pattern", true)
		return
	}

	patterns, ok := textmatch.GlobList(v.String)
	if !ok {
		f.gap("unsupported_pattern", true)
	}

	f.patterns[f.decl.Path] = patterns
	for _, pattern := range patterns {
		for _, d := range f.docs {
			name := d.Artifact().Metadata().Path

			a, ok := f.addresses[name]
			if !ok || a.Namespace != f.addr.Namespace || f.files[a] != name {
				continue
			}

			if f.glob(pattern, a.Name) && !slices.Contains(f.decl.Matches, name) {
				if len(f.decl.Matches) >= 256 {
					f.gap("match_limit", true)
					return
				}

				if name == f.decl.Path {
					f.decl.SelfMatch = true
				}

				f.decl.Matches = append(f.decl.Matches, name)
			}

			if f.left <= 0 || f.ctx.Err() != nil {
				f.gap("pattern_limit", true)
				return
			}
		}
	}

	f.overlaps()
}

func (f *hostFile) overlaps() {
	for _, previous := range f.a.Hosts {
		if previous.Kind != "instructions" || f.addresses[previous.Path].Namespace != f.addr.Namespace {
			continue
		}

		if f.intersects(previous.Path) {
			f.decl.PatternOverlaps = append(f.decl.PatternOverlaps, previous.Path)
		}

		for _, name := range f.decl.Matches {
			f.left -= len(previous.Matches) + 1
			if f.left <= 0 {
				f.gap("overlap_limit", true)
				return
			}

			if slices.Contains(previous.Matches, name) {
				f.decl.Overlaps = append(f.decl.Overlaps, previous.Path)
				break
			}
		}
	}
}

func (f *hostFile) glob(pattern, name string) bool {
	parts := strings.Split(name, "/")

	f.left -= (len(pattern) + 1) * (len(parts) + 1)
	if f.left <= 0 {
		return false
	}

	return textmatch.MatchGlob(pattern, name)
}

func (f *hostFile) intersects(other string) bool {
	for _, a := range f.patterns[f.decl.Path] {
		for _, b := range f.patterns[other] {
			if f.ctx.Err() != nil || f.left <= 0 {
				f.gap("overlap_limit", true)
				return false
			}

			ok, known := textmatch.GlobIntersection(a, b, &f.left)
			if !known {
				f.gap("overlap_limit", true)
				return false
			}

			if ok {
				return true
			}
		}
	}

	return false
}

var (
	descriptionCue = regexp.MustCompile(`(?i)^\s+(?:for|as|to illustrate|such as)\s|\b(?:would|could|might)\b`)
	obligationCue  = regexp.MustCompile(`(?i)\b(?:required|must|mandatory|execute|invoke|run|install)\b`)
	exampleLabel   = regexp.MustCompile(`(?i)(?:^|\s)examples?\s*:`)
	commandLabel   = regexp.MustCompile(`(?i)(?:^|\s)(?:run|invoke|execute|python[0-9.]*|bash|sh|node|ruby|perl|read|load|open|see)\s+`)
)

func resourceContext(raw string, start, end int) string {
	prefix := raw[max(0, start-1024):start]
	prefix = prefix[strings.LastIndexByte(prefix, '\n')+1:]
	tail, _, _ := strings.Cut(raw[end:min(len(raw), end+512)], "\n")

	clean := strings.NewReplacer("*", "", "`", "", "_", " ").Replace(prefix)
	switch {
	case strings.HasSuffix(strings.TrimSuffix(prefix, "./"), "]("):
		return "link_reference"
	case commandLabel.MatchString(clean) || strings.HasPrefix(strings.TrimSpace(tail), "--"):
		return "instruction_reference"
	case strings.HasPrefix(raw[start:], "scripts/") && len(tail) > 0 && (tail[0] == ' ' || tail[0] == '\t'):
		return "text_reference"
	case exampleLabel.MatchString(clean) || illustrativeList(raw[:start]):
		return "example_reference"
	}

	return "text_reference"
}

func illustrativeList(before string) bool {
	block := strings.ReplaceAll(before[max(0, len(before)-2048):], "\r\n", "\n")

	i := strings.LastIndex(block, "\n\n")
	if i < 0 {
		return false
	}

	list := strings.TrimSpace(block[i+2:])
	if len(list) == 0 || !strings.ContainsAny(list[:1], "0123456789-*+") {
		return false
	}

	intro := block[:i]

	return exampleLabel.MatchString(intro[strings.LastIndexByte(intro, '\n')+1:])
}

func (f *hostFile) classifyResource(r *report.HostResource, name string) {
	start, end := r.Source.ByteStart, r.Source.ByteEnd

	raw := f.d.Artifact().Content()
	for _, c := range f.contexts {
		if start < c.Span.Start || end > c.Span.End {
			continue
		}

		if c.Kind == "code" {
			r.Context = c.Kind
			r.Kind = "code_reference"

			return
		}

		if r.Context == "" || c.Kind == "list_item" {
			r.Context = c.Kind
		}
	}

	if r.Kind != "example_reference" || r.Context != "list_item" || start == 0 || end >= len(raw) || raw[start-1] != 96 || raw[end] != 96 {
		return
	}

	suffix, _, _ := strings.Cut(raw[end+1:min(len(raw), end+512)], "\n")
	if !descriptionCue.MatchString(suffix) || obligationCue.MatchString(suffix) || commandLabel.MatchString(suffix) || strings.HasPrefix(strings.TrimSpace(suffix), "-") {
		return
	}

	used, complete := f.codeReference(name)

	r.CodeUse = used
	if used {
		r.Kind = "code_reference"
	} else if complete && r.Status == "" {
		r.Status = "illustration"
	}
}

func (f *hostFile) codeReference(name string) (bool, bool) {
	for path := range f.excluded {
		if f.addr.Namespace == artifact.RootNamespace && (f.root == "." || strings.HasPrefix(path, f.root+"/")) {
			return false, false
		}
	}

	for _, d := range f.docs {
		m := d.Artifact().Metadata()

		a, ok := f.addresses[m.Path]
		if !ok || a.Namespace != f.addr.Namespace || f.root != "." && !strings.HasPrefix(a.Name, f.root+"/") || strings.HasSuffix(strings.ToLower(a.Name), ".md") {
			continue
		}

		text := d.Artifact().Content()

		f.remaining -= len(text) + 1
		if f.remaining < 0 || m.Status != report.CaptureCaptured || f.ctx.Err() != nil {
			return false, false
		}

		base := path.Base(name)
		if strings.Contains(text, name) || strings.Contains(text, "'"+base+"'") || strings.Contains(text, "\""+base+"\"") {
			return true, true
		}
	}

	return false, true
}
