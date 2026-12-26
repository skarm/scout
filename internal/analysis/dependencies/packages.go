package dependencies

import (
	"context"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/internal/textmatch"
	"github.com/skarm/scout/report"

	"golang.org/x/mod/semver"
)

const (
	maxDependencyNameBytes    = 256
	maxDependencyVersionBytes = 256
	maxNPMLockDepth           = 32
	maxDeclarations           = 8192
)

const (
	pyprojectName  = "pyproject.toml"
	uvLockName     = "uv.lock"
	poetryLockName = "poetry.lock"
	pipfileName    = "pipfile"
)

const (
	pyRequirementName   = `[A-Za-z0-9][A-Za-z0-9_.-]*`
	pyRequirementExtras = `(?:[ \t]*\[[ \t]*(?:` + pyRequirementName + `(?:[ \t]*,[ \t]*` + pyRequirementName + `)*)?[ \t]*\])?`
)

var (
	requirement        = regexp.MustCompile(`^(` + pyRequirementName + `)` + pyRequirementExtras + `\s*(===|==|~=|>=|<=|!=|>|<)?\s*([^\s;#]+)?`)
	requirementSpacing = regexp.MustCompile(`[ \t]*(===|==|~=|>=|<=|!=|>|<|,|\[|\])[ \t]*`)
	exactPyVersion     = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?$`)
)

//nolint:gochecknoglobals // Read-only manifest filename set shared by dependency captures.
var pythonTOMLNames = map[string]bool{pyprojectName: true, uvLockName: true, poetryLockName: true, pipfileName: true}

type declaration struct {
	section, group, spec, directness string
	indirect                         bool
}

type dependencyAdder func(eco, pkg, version, kind string, node *jsonconfig.Node, info declaration)

type requirementDeclaration struct {
	name, version, kind string
	partial, skip       bool
}

func exactNPM(v string) bool { return textmatch.Version(v) && semver.IsValid("v"+v) }

func appendDecl(out *report.DependencyReport, doc document.File, u *document.Unit, eco, name, version, semantics string, span source.Span, info declaration) bool {
	if len(out.Declarations) >= maxDeclarations {
		return false
	}

	if eco == report.EcosystemPyPI {
		// Unicode lowercasing can turn a non-ASCII name into an unrelated
		// valid package (for example, the Kelvin sign becomes "k").
		if !pythonDependencyName(name) {
			return false
		}

		name = normalizePyPIName(name)
	}

	if !(textmatch.Token(name, maxDependencyNameBytes, "@/_.-") && (textmatch.Alnum(name[0]) || name[0] == '@')) || len(version) > maxDependencyVersionBytes {
		return false
	}
	// Source references and digests retain the declaration. An unresolved source
	// specifier may carry a credential-bearing URL: do not print it as a version.
	if semantics == report.VersionUnresolved {
		version = "unresolved"
	}

	specHash := ""
	if info.section != "" {
		specHash = artifact.Hash([]byte(strconv.Quote(info.group) + "\x00" + info.spec))
	}

	ref, ok := declarationSource(doc, u, span)
	if !ok {
		return false
	}

	m := doc.Artifact().Metadata()
	span = source.Span{Start: ref.ByteStart, End: ref.ByteEnd}

	id := artifact.Hash([]byte("dependency-v2\x00" + m.Path + "\x00" + m.SHA256 + "\x00" + eco + "\x00" + name + "\x00" + strconv.Itoa(span.Start) + "\x00" + strconv.Itoa(span.End) + "\x00" + strconv.Itoa(len(out.Declarations))))
	out.Declarations = append(out.Declarations, report.Dependency{
		ID:                id,
		Ecosystem:         eco,
		Module:            name,
		DeclaredVersion:   version,
		VersionSemantics:  semantics,
		Section:           info.section,
		DeclarationSHA256: specHash,
		Directness:        info.directness,
		Indirect:          info.indirect || info.directness == "indirect",
		Replacement:       "none",
		Source:            ref,
	})

	return true
}

func declarationSource(doc document.File, u *document.Unit, span source.Span) (report.SourceRef, bool) {
	if u != nil {
		var err error

		span, err = u.View.Original(span)
		if err != nil {
			return report.SourceRef{}, false
		}
	}

	raw := doc.Artifact().Content()
	if span.Start < 0 || span.End > len(raw) || span.Start >= span.End {
		return report.SourceRef{}, false
	}

	m := doc.Artifact().Metadata()

	spanDigest := m.SHA256
	if span.Start != 0 || span.End != len(raw) {
		spanDigest = artifact.Hash([]byte(raw[span.Start:span.End]))
	}

	ref := report.SourceRef{
		Path:       m.Path,
		SHA256:     m.SHA256,
		ByteStart:  span.Start,
		ByteEnd:    span.End,
		SpanSHA256: spanDigest,
	}

	return ref, true
}

func collectPackages(ctx context.Context, doc document.File, out *report.DependencyReport) {
	name := strings.ToLower(doc.Artifact().BaseName())
	switch {
	case pythonTOMLNames[name]:
		collectPythonTOML(ctx, doc, out, name)
	case name == "requirements.txt" || strings.HasPrefix(name, "requirements-") && strings.HasSuffix(name, ".txt"):
		collectRequirements(ctx, doc, out)
	case language.JSONDependencyManifest(name):
		collectJSONPackages(ctx, doc, out, name)
	}
}

func collectJSONPackages(ctx context.Context, doc document.File, out *report.DependencyReport, name string) {
	unit, root, status := manifestTree(doc, language.JSON)

	mi := len(out.Manifests)
	out.Manifests = append(out.Manifests, report.DependencyManifest{
		Path:          doc.Artifact().Metadata().Path,
		Status:        status,
		Parser:        "json-stdlib-strict",
		ParserVersion: "1",
	})

	if root == nil {
		return
	}

	if root.Kind != jsonconfig.KindObject {
		out.Manifests[mi].Status = report.OutcomePartial
		return
	}

	slots := map[string]int{}
	partial := false
	add := func(eco, pkg, v, kind string, n *jsonconfig.Node, info declaration) {
		if !appendDecl(out, doc, &unit, eco, pkg, v, kind, n.Span, info) {
			partial = true
		} else if info.section == "packages" && eco == report.EcosystemNPM {
			slots[info.group] = len(out.Declarations) - 1
		}
	}

	malformed := collectJSONDeclarations(ctx, name, root, unit.View.Text(), add)
	if len(slots) > 0 {
		linkNPMParents(ctx, root.Get("packages"), slots, out.Declarations)
	}

	if partial || malformed {
		out.Manifests[mi].Status = report.OutcomePartial
	}
}

func manifestTree(doc document.File, language string) (document.Unit, *jsonconfig.Node, string) {
	for _, unit := range doc.Units() {
		if unit.Language != language || unit.Origin != "file" {
			continue
		}

		if tree, ok := unit.Tree.(parse.JSONTree); ok {
			return unit, tree.Root, unit.Status
		}

		return unit, nil, unit.Status
	}

	return document.Unit{}, nil, report.OutcomeUnsupported
}

func collectJSONDeclarations(ctx context.Context, name string, root *jsonconfig.Node, text string, add dependencyAdder) bool {
	switch name {
	case "package.json":
		return collectPackageManifest(root, add)
	case "pipfile.lock":
		return collectPipfileLock(ctx, root, add)
	default:
		return collectNPMLock(ctx, root, text, add)
	}
}

func collectPackageManifest(root *jsonconfig.Node, add dependencyAdder) bool {
	partial := false

	for _, field := range npmSections() {
		n := root.Get(field)
		if n == nil {
			continue
		}

		if n.Kind != jsonconfig.KindObject {
			partial = true
			continue
		}

		for _, m := range n.Members {
			v, ok := m.Value.Text()
			if !ok {
				partial = true
				continue
			}

			kind := report.VersionUnresolved
			if exactNPM(v) {
				kind = report.VersionExactDeclaration
			}

			add(report.EcosystemNPM, m.Key, v, kind, m.Value, declaration{section: field, spec: strings.TrimSpace(v)})
		}
	}

	return partial
}

func collectPipfileLock(ctx context.Context, root *jsonconfig.Node, add dependencyAdder) bool {
	metadata := root.Get("_meta")
	indexes := pipfileSources(metadata.Get("sources"))

	if metadata != nil && metadata.Kind != jsonconfig.KindObject {
		indexes = pipfileIndexes{}
	}

	partial := !indexes.valid

	for _, category := range root.Members {
		if category.Key == "_meta" {
			continue
		}

		if ctx.Err() != nil {
			return true
		}

		n := category.Value

		if n.Kind != jsonconfig.KindObject {
			partial = true
			continue
		}

		for _, m := range n.Members {
			if ctx.Err() != nil {
				return true
			}

			v, ok := m.Value.Get("version").Text()
			if !ok {
				partial = true

				if m.Value.Get("git") == nil && m.Value.Get("path") == nil && m.Value.Get("file") == nil {
					continue
				}
			}

			kind := report.VersionUnresolved

			if pipfileExactVersion(m.Value, v, indexes) {
				v = strings.TrimPrefix(v, "==")
				kind = report.VersionExactLockfile
			}

			add(report.EcosystemPyPI, m.Key, v, kind, m.Value, declaration{
				section: "pipfile-lock", group: category.Key, spec: indexes.lockSpec(m.Value, v),
			})
		}
	}

	return partial
}

func collectNPMLock(ctx context.Context, root *jsonconfig.Node, text string, add dependencyAdder) bool {
	partial := false
	lv := root.Get("lockfileVersion")

	v := ""
	if lv != nil && lv.Kind == jsonconfig.KindNumber {
		v = text[lv.Span.Start:lv.Span.End]
	}

	switch v {
	case "2", "3":
		n := root.Get("packages")
		if n == nil || n.Kind != jsonconfig.KindObject {
			partial = true
			break
		}

		partial = collectNPMPackages(ctx, n, add)
	case "1":
		partial = collectNPMLockV1(ctx, root.Get("dependencies"), 0, add)
	default:
		partial = true
	}

	return partial
}

func collectNPMPackages(ctx context.Context, n *jsonconfig.Node, add dependencyAdder) bool {
	direct, known, partial := npmDirectPackages(ctx, n)
	root := n.Get("")

	for _, m := range n.Members {
		if ctx.Err() != nil {
			return true
		}

		if m.Key == "" {
			continue
		}

		if !strings.Contains("/"+m.Key, "/node_modules/") && workspaceMember(root, m.Key) {
			continue
		}

		if validWorkspaceLink(n, m.Value, m.Key) {
			continue
		}

		pkg, v, kind, ok := npmPackageCoordinate(m.Key, m.Value)
		if !ok {
			partial = true
			continue
		}

		relation := "unknown"
		if direct[m.Key] {
			relation = "direct"
		} else if known {
			relation = "indirect"
		}

		add(report.EcosystemNPM, pkg, v, kind, m.Value, declaration{section: "packages", group: m.Key, spec: npmLockSpec(v, m.Value), directness: relation})
	}

	return partial
}

func npmPackageCoordinate(name string, n *jsonconfig.Node) (string, string, string, bool) {
	const modules = "/node_modules/"

	p := "/" + name

	i := strings.LastIndex(p, modules)
	if i < 0 {
		return "", "", "", false
	}

	pkg := p[i+len(modules):]
	if explicit, ok := n.Get("name").Text(); ok {
		pkg = explicit
	}

	v, ok := n.Get("version").Text()
	if !ok {
		return "", "", "", false
	}

	kind := npmLockSemantics(v, n.Get("resolved"))
	if n.Get("link") != nil {
		kind = report.VersionUnresolved
	}

	return pkg, v, kind, true
}

func collectNPMLockV1(ctx context.Context, n *jsonconfig.Node, depth int, add dependencyAdder) bool {
	if n == nil {
		return false
	}

	if depth > maxNPMLockDepth || n.Kind != jsonconfig.KindObject {
		return true
	}

	partial := false

	for _, member := range n.Members {
		if ctx.Err() != nil {
			return true
		}

		version, ok := member.Value.Get("version").Text()
		if !ok {
			partial = true
			continue
		}

		kind := npmLockSemantics(version, member.Value.Get("resolved"))

		relation := "unknown"
		if depth > 0 {
			relation = "indirect"
		}

		add(report.EcosystemNPM, member.Key, version, kind, member.Value, declaration{section: "dependencies", spec: npmLockSpec(version, member.Value), directness: relation})

		if collectNPMLockV1(ctx, member.Value.Get("dependencies"), depth+1, add) {
			partial = true
		}
	}

	return partial
}

func normalizePyPIName(s string) string {
	var out strings.Builder

	dash := false

	for _, r := range strings.ToLower(s) {
		if r == '_' || r == '.' || r == '-' {
			if !dash {
				out.WriteByte('-')
			}

			dash = true
		} else {
			out.WriteRune(r)

			dash = false
		}
	}

	return out.String()
}

func collectRequirements(ctx context.Context, doc document.File, out *report.DependencyReport) {
	mi := len(out.Manifests)
	out.Manifests = append(out.Manifests, report.DependencyManifest{
		Path:          doc.Artifact().Metadata().Path,
		Status:        report.OutcomeCompleted,
		Parser:        "pep508-constrained-lines",
		ParserVersion: "3",
	})
	raw := doc.Artifact().Content()

	publicSource := requirementsPublicSource(ctx, raw)
	for span, s := range requirementLines(raw, false) {
		if ctx.Err() != nil {
			out.Manifests[mi].Status = report.OutcomeCancelled
			return
		}

		if s == "" {
			continue
		}

		parsed := parseRequirementLine(s, raw[span.Start:span.End])
		if parsed.partial {
			out.Manifests[mi].Status = report.OutcomePartial
		}

		if parsed.skip {
			continue
		}

		pkg, v, kind := parsed.name, parsed.version, parsed.kind
		if !publicSource {
			kind = report.VersionUnresolved
		}
		// Preserve declarations, but do not promote ranges or unresolved sources
		// to complete coverage without a resolver for their selected versions.
		if kind == report.VersionUnresolved {
			out.Manifests[mi].Status = report.OutcomePartial
		}

		if !appendDecl(out, doc, nil, report.EcosystemPyPI, pkg, v, kind, span, declaration{section: "requirements", spec: requirementSpec(s, pkg)}) {
			out.Manifests[mi].Status = report.OutcomePartial
			return
		}
	}
}

func parseRequirementLine(s, physical string) requirementDeclaration {
	if strings.HasPrefix(s, "-") || strings.Contains(physical, "\\") {
		return requirementDeclaration{partial: true, skip: true}
	}

	parts := requirement.FindStringSubmatch(s)
	if parts == nil || !pythonDependencyName(parts[1]) {
		return requirementDeclaration{partial: true, skip: true}
	}

	partial := len(parts[0]) != len(s)

	kind := report.VersionUnresolved
	if parts[2] == "==" && exactPyVersion.MatchString(parts[3]) && !partial {
		kind = report.VersionExactDeclaration
	}

	return requirementDeclaration{name: parts[1], version: parts[3], kind: kind, partial: partial}
}

// A different registry/source may serve different bytes for the same name/version.
// We do not query the public ecosystem database as if that origin were resolved.
func trustedNPMResolution(n *jsonconfig.Node) bool {
	if n == nil {
		return true
	} // Missing provenance is reported as a declaration, not attested installation.

	s, ok := n.Text()
	if !ok {
		return false
	}

	u, e := url.Parse(s)

	return e == nil && u.Scheme == "https" && u.Host == "registry.npmjs.org" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}

// Only the package's own resolution belongs in its fingerprint. In v1 a
// package entry can also contain the entire subtree of nested dependencies.
func npmLockSpec(version string, entry *jsonconfig.Node) string {
	if resolved, ok := entry.Get("resolved").Text(); ok {
		return version + "\x00" + artifact.Hash([]byte(resolved))
	}

	return version
}

func npmLockSemantics(version string, resolved *jsonconfig.Node) string {
	if exactNPM(version) && trustedNPMResolution(resolved) {
		return report.VersionExactLockfile
	}

	return report.VersionUnresolved
}

// Normalize spacing in the requirement head only. Preserve quoted marker
// values, URL fragments and source strings verbatim.
func requirementSpec(line, name string) string {
	spec := strings.TrimSpace(line[len(name):])
	if i := strings.IndexAny(spec, ";@"); i >= 0 {
		return compactRequirementHead(spec[:i]) + spec[i:]
	}

	return compactRequirementHead(spec)
}

func compactRequirementHead(s string) string {
	return requirementSpacing.ReplaceAllString(strings.TrimSpace(s), "$1")
}
