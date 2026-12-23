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
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

type hostIndex struct {
	requested string
	ctx       context.Context
	a         *report.Assessment
	files     map[document.Address]string
	addresses map[string]document.Address
	docs      []document.File
	left      int
}
type hostFile struct {
	*hostIndex
	d    document.File
	addr document.Address
	root string
	decl report.HostDeclaration
}

func HostDeclarations(ctx context.Context, docs []document.File, addresses map[string]document.Address, a *report.Assessment, requested string) {
	h := hostIndex{requested, ctx, a, map[document.Address]string{}, addresses, docs, 1 << 18}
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

		f := hostFile{&h, d, addr, path.Dir(addr.Name), report.HostDeclaration{Path: m.Path, Host: report.HostCopilotCLI}}
		if !f.classify() {
			continue
		}

		if len(a.Hosts) >= maxMetadataRecords || h.left <= 0 {
			f.gap("host_limit", true)
			return
		}

		f.collect()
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
		r.Captured = f.files[document.Address{Namespace: f.addr.Namespace, Name: path.Join(f.root, name)}]
	}

	if r.Captured == "" {
		f.gap("resource_not_captured", false)
	}

	f.decl.Resources = append(f.decl.Resources, r)
}

func (f *hostFile) resources() {
	raw := f.d.Artifact().Content()

	re := regexp.MustCompile(`(?:^|[[:space:](\x60'"])(?:\./)?((?:scripts|references|assets)/[[:alnum:]_./-]+)`)
	for i, m := range re.FindAllStringSubmatchIndex(raw, 257) {
		if i >= 256 {
			f.gap("resource_limit", true)
			return
		}

		name := strings.TrimRight(raw[m[2]:m[3]], ".")
		if path.Ext(name) == "" {
			continue
		}

		f.resource("text_reference", name, f.ref(source.Span{Start: m[2], End: m[2] + len(name)}))
	}
}

func (f *hostFile) match(v *jsonconfig.Node) {
	if v.Kind != jsonconfig.KindString || len(v.String) > 2048 || strings.ContainsAny(v.String, "{}[]") {
		f.gap("unsupported_pattern", true)
		return
	}

	for _, raw := range strings.Split(v.String, ",") {
		pattern := strings.TrimSpace(raw)
		if !simpleGlob(pattern) {
			f.gap("unsupported_pattern", true)
			continue
		}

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
		if previous.Kind != "instructions" {
			continue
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

func simpleGlob(p string) bool {
	if p == "" || strings.ContainsAny(p, "!{}\\") || path.IsAbs(p) {
		return false
	}

	for _, part := range strings.Split(p, "/") {
		if part == "" || part == ".." || part == "." || strings.Contains(part, "**") && part != "**" {
			return false
		}

		if _, err := path.Match(part, ""); err != nil {
			return false
		}
	}

	return true
}

func (f *hostFile) glob(pattern, name string) bool {
	parts := strings.Split(name, "/")

	f.left -= (len(pattern) + 1) * (len(parts) + 1)
	if f.left <= 0 {
		return false
	}

	prev := make([]bool, len(parts)+1)
	prev[0] = true

	for _, p := range strings.Split(pattern, "/") {
		if p == "**" {
			for j := range parts {
				prev[j+1] = prev[j+1] || prev[j]
			}

			continue
		}

		for j := len(parts) - 1; j >= 0; j-- {
			ok, _ := path.Match(p, parts[j])
			prev[j+1] = prev[j] && ok
		}

		prev[0] = false
	}

	return prev[len(parts)]
}
