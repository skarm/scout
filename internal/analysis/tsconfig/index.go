// Package tsconfig resolves project settings solely from captured JSON trees.
package tsconfig

import (
	"context"
	"path"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/report"
)

type (
	location = document.Address
	options  struct {
		base     string
		paths    *jsonconfig.Node
		origin   string
		origins  map[string]location
		settings map[string]*jsonconfig.Node
	}
)

// Index keeps namespaces separate even if archives contain identical paths.
type Index struct {
	digests    map[location]string
	inherits   map[location][]location
	incomplete map[location]bool
	roots      map[location]*jsonconfig.Node
	configs    map[location]options
	files      map[location]string
	pending    map[location]bool
	budget     int
	assessment *report.Assessment
}

func Build(ctx context.Context, docs []document.File, addresses map[string]location, a *report.Assessment) *Index {
	x := &Index{digests: map[location]string{}, inherits: map[location][]location{}, incomplete: map[location]bool{}, roots: map[location]*jsonconfig.Node{}, configs: map[location]options{}, files: map[location]string{}, pending: map[location]bool{}, budget: 65536, assessment: a}

	var order []location

	for _, d := range docs {
		meta := d.Artifact().Metadata()
		name := meta.Path

		loc, ok := addresses[name]
		if !ok || meta.Status != report.CaptureCaptured {
			continue
		}

		if previous, exists := x.files[loc]; exists {
			if previous != "" {
				x.gap(loc, nil, "ambiguous_project_address")
			}

			x.files[loc] = ""
			delete(x.roots, loc)
			delete(x.digests, loc)

			continue
		}

		x.files[loc] = name

		x.digests[loc] = meta.SHA256
		if path.Ext(loc.Name) != ".json" {
			continue
		}

		for _, u := range d.Units() {
			if t, ok := u.Tree.(parse.JSONTree); ok && u.Origin == "file" && t.Root != nil {
				x.roots[loc] = t.Root
			}
		}

		if artifact.TypeScriptConfig(loc.Name) {
			order = append(order, loc)
		}
	}

	for _, loc := range order {
		if ctx.Err() != nil {
			break
		}

		if x.files[loc] != "" {
			x.resolve(loc, 0)
		}
	}

	return x
}

func (x *Index) gap(l location, n *jsonconfig.Node, reason string) {
	x.gapAt(l, l, n, reason)
}

// An inherited setting affects the consuming project, but its span belongs
// to the file where the setting was declared.
func (x *Index) gapAt(project, origin location, n *jsonconfig.Node, reason string) {
	x.incomplete[project] = true
	if x.assessment == nil {
		return
	}

	g := report.AnalysisGap{Area: "resolution", Check: "tsconfig", Path: x.files[origin], Reason: reason}
	if n != nil {
		g.Start = n.Span.Start
		g.End = n.Span.End
	}

	x.assessment.Missing(g)
}

func (x *Index) resolve(l location, depth int) options {
	if v, ok := x.configs[l]; ok {
		return v
	}

	root := x.roots[l]
	if depth >= 32 || x.budget <= 0 {
		x.gap(l, root, "config_budget")
		return options{}
	}

	if x.pending[l] {
		x.gap(l, root, "config_cycle")
		return options{}
	}

	if root == nil || root.Kind != jsonconfig.KindObject {
		x.gap(l, root, "invalid_config")
		return options{}
	}

	x.pending[l] = true
	defer delete(x.pending, l)

	v := options{origins: map[string]location{}, settings: map[string]*jsonconfig.Node{}}
	x.parents(l, root.Get("extends"), depth, &v)
	x.apply(l, root, &v)

	if refs := root.Get("references"); refs != nil {
		if refs.Kind != jsonconfig.KindArray {
			x.gap(l, refs, "unsupported_config_reference")
		}

		for _, r := range refs.Elements {
			if !x.spend(l, r) {
				break
			}

			x.parent(l, r.Get("path"), depth, false)
		}
	}

	x.validate(l, v)
	x.configs[l] = v

	return v
}

func (x *Index) apply(l location, root *jsonconfig.Node, v *options) {
	dir := path.Dir(l.Name)

	if opt := root.Get("compilerOptions"); opt != nil {
		if node := opt.Get("baseUrl"); node != nil {
			base, ok := node.Text()

			v.base = path.Join(dir, base)
			if !ok {
				v.base = ""

				x.gap(l, node, "invalid_compiler_option")
			} else if path.IsAbs(base) || !local(v.base) {
				v.base = ""

				x.gap(l, opt.Get("baseUrl"), "external_base_url")
			}
		}

		if paths := opt.Get("paths"); paths != nil {
			if len(paths.Members) > 512 || paths.Kind != jsonconfig.KindObject {
				x.gap(l, paths, "unsupported_paths")
				paths = nil
			}

			v.paths = paths
			v.origin = dir
		}

		for _, key := range []string{"rootDir", "outDir", "module", "moduleResolution", "noEmit", "emitDeclarationOnly", "allowJs"} {
			if node := opt.Get(key); node != nil {
				v.settings[key] = node
				v.origins[key] = l
			}
		}
	}

	for _, key := range []string{"include", "exclude", "files"} {
		if node := root.Get(key); node != nil {
			v.settings[key] = node
			v.origins[key] = l
		}
	}
}

func (x *Index) spend(l location, n *jsonconfig.Node) bool {
	return x.spendAt(l, l, n)
}

func (x *Index) spendAt(project, origin location, n *jsonconfig.Node) bool {
	if x.budget <= 0 {
		x.gapAt(project, origin, n, "config_budget")
		return false
	}

	x.budget--

	return true
}

func (x *Index) parents(l location, n *jsonconfig.Node, depth int, v *options) {
	if n == nil {
		return
	}

	nodes := []*jsonconfig.Node{n}
	if n.Kind == jsonconfig.KindArray {
		nodes = n.Elements
	}

	for _, p := range nodes {
		if !x.spend(l, p) {
			return
		}

		parent := x.parent(l, p, depth, true)
		if parent.base != "" {
			v.base = parent.base
		}

		if parent.paths != nil {
			v.paths = parent.paths
			v.origin = parent.origin
		}

		for k, val := range parent.settings {
			v.settings[k] = val
			v.origins[k] = parent.origins[k]
		}
	}
}

func (x *Index) parent(l location, p *jsonconfig.Node, depth int, inherit bool) options {
	ref, ok := p.Text()
	if !ok || ref == "" || len(ref) > 4096 || path.IsAbs(ref) || strings.ContainsAny(ref, "\\:") || inherit && !strings.HasPrefix(ref, ".") {
		x.gap(l, p, "unsupported_config_reference")
		return options{}
	}

	name := path.Join(path.Dir(l.Name), ref)
	if local(name) {
		for _, candidate := range configTargets(name, inherit) {
			parent := location{Namespace: l.Namespace, Name: candidate}
			if _, exists := x.files[parent]; !exists {
				continue
			}

			if x.files[parent] == "" {
				x.gap(l, p, "ambiguous_project_address")
				return options{}
			}

			if inherit {
				x.inherits[l] = append(x.inherits[l], parent)
			}

			return x.resolve(parent, depth+1)
		}
	}

	x.gap(l, p, "config_not_captured")

	return options{}
}

func configTargets(name string, inherit bool) []string {
	if path.Ext(name) == ".json" {
		return []string{name}
	}

	if !inherit {
		return []string{path.Join(name, "tsconfig.json")}
	}

	return []string{name, name + ".json", path.Join(name, "tsconfig.json")}
}

func local(s string) bool {
	return s != "" && s != ".." && !strings.HasPrefix(s, "../") && !path.IsAbs(s) && !strings.ContainsAny(s, "\\:")
}

// Candidates returns captured absolute inventory paths in substitution order.
func (x *Index) Candidates(l location, module string) []string {
	if x == nil || len(x.configs) == 0 || len(module) > 4096 || !local(module) {
		return nil
	}

	for dir := path.Dir(l.Name); ; dir = path.Dir(dir) {
		if v, ok := x.configs[location{Namespace: l.Namespace, Name: path.Join(dir, "tsconfig.json")}]; ok {
			return v.expand(module)
		}

		if dir == "." || path.Dir(dir) == dir {
			return nil
		}
	}
}

func (v options) expand(module string) []string {
	var choice *jsonconfig.Node

	best := -1
	capture := ""

	if v.paths != nil {
		for _, m := range v.paths.Members {
			if m.Key == module {
				choice = m.Value
				capture = ""

				break
			}

			pre, post, star := strings.Cut(m.Key, "*")
			if star && len(pre) > best && len(module) >= len(pre)+len(post) && strings.HasPrefix(module, pre) && strings.HasSuffix(module, post) {
				best = len(pre)
				choice = m.Value
				capture = module[len(pre) : len(module)-len(post)]
			}
		}
	}

	var out []string

	if choice != nil {
		for _, n := range choice.Elements {
			target, ok := mappingTarget(n)
			if !ok {
				continue
			}

			name := path.Join(first(v.base, v.origin), strings.Replace(target, "*", capture, 1))
			if local(name) {
				out = append(out, name)
			}

			if len(out) == 32 {
				break
			}
		}
	}

	if v.base != "" {
		out = append(out, path.Join(v.base, module))
	}

	return out
}

func first(base, origin string) string {
	if base != "" {
		return base
	}

	return origin
}

// Target resolves captured source and directory-index candidates in the same namespace.
func (x *Index) Target(l location, name string) string {
	for _, suffix := range []string{"", ".ts", ".tsx", ".mts", ".cts", ".js", "/index.ts", "/index.tsx", "/index.js"} {
		if f := x.files[location{Namespace: l.Namespace, Name: name + suffix}]; f != "" {
			return f
		}
	}

	return ""
}

func (x *Index) validate(l location, v options) {
	x.validateFlags(l)

	for _, key := range []string{"module", "moduleResolution", "rootDir", "outDir", "include", "exclude", "files"} {
		n := v.settings[key]
		if n != x.roots[l].Get(key) && n != x.roots[l].Get("compilerOptions").Get(key) {
			continue
		}

		if n == nil {
			continue
		}

		switch key {
		case "include", "exclude", "files":
			if n.Kind != jsonconfig.KindArray {
				x.gap(l, n, "invalid_project_list")
				continue
			}

			for _, item := range n.Elements {
				if !x.spend(l, item) {
					return
				}

				if _, ok := item.Text(); !ok {
					x.gap(l, item, "invalid_project_pattern")
				}
			}
		default:
			if _, ok := n.Text(); !ok {
				x.gap(l, n, "invalid_compiler_option")
			}
		}
	}

	x.validatePaths(l, v)
}

func mappingTarget(n *jsonconfig.Node) (string, bool) {
	target, ok := n.Text()
	return target, ok && len(target) <= 4096 && strings.Count(target, "*") <= 1 && !path.IsAbs(target) && !strings.ContainsAny(target, "\\:")
}

func (x *Index) validatePaths(l location, v options) {
	if v.paths == nil || v.paths != x.roots[l].Get("compilerOptions").Get("paths") {
		return
	}

	for _, m := range v.paths.Members {
		if !x.spend(l, m.Value) {
			return
		}

		if len(m.Value.Elements) == 0 || len(m.Value.Elements) > 32 || strings.Count(m.Key, "*") > 1 {
			x.gap(l, m.Value, "unsupported_mapping")
			continue
		}

		for _, target := range m.Value.Elements {
			if !x.spend(l, target) {
				return
			}

			if _, ok := mappingTarget(target); !ok {
				x.gap(l, target, "unsupported_mapping")
			}
		}
	}
}

func (x *Index) validateFlags(l location) {
	opt := x.roots[l].Get("compilerOptions")
	if opt != nil && opt.Kind != jsonconfig.KindObject {
		x.gap(l, opt, "invalid_compiler_option")
	}

	for _, key := range []string{"noEmit", "allowJs", "emitDeclarationOnly"} {
		if flag := opt.Get(key); flag != nil && flag.Kind != jsonconfig.KindBool {
			x.gap(l, flag, "invalid_compiler_option")
		}
	}
}
