package metadata

import (
	"encoding/hex"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/mcpsnapshot"
	"github.com/skarm/scout/report"
)

type catalogChain struct {
	pages    map[string]catalogPage
	problem  string
	count    int
	complete *report.CatalogEvidence
}
type catalogPage struct {
	evidence report.CatalogPage
	entries  []*jsonconfig.Node
}

func capabilityProblem(n *jsonconfig.Node, present bool) string {
	if n == nil {
		if present {
			return "catalog_undeclared"
		}

		return ""
	}

	if n.Kind != jsonconfig.KindObject || !optionalField(n, "listChanged", jsonconfig.KindBool) || !optionalField(n, "subscribe", jsonconfig.KindBool) {
		return "capability_invalid"
	}

	return ""
}

func optionalField(n *jsonconfig.Node, key, kind string) bool {
	v := n.Get(key)
	return v == nil || v.Kind == kind
}

// A page belongs only to its namespace and the exact parent bytes.
func (idx *remoteIndex) catalog(f hostFile, u document.Unit, root *jsonconfig.Node) {
	parent, _ := root.Get("snapshot_sha256").Text()
	method, _ := root.Get("method").Text()

	if len(parent) != 64 {
		return
	}

	if _, err := hex.DecodeString(parent); err != nil {
		return
	}

	for _, spec := range catalogSpecs() {
		if method != spec.method {
			continue
		}

		key := remoteKey{f.addr.Namespace, strings.ToLower(parent), method}

		chain := idx.catalogs[key]
		if chain == nil {
			chain = &catalogChain{pages: map[string]catalogPage{}}
			idx.catalogs[key] = chain
		}

		if chain.problem == "" {
			chain.problem = chain.add(f, u, root, spec)
		}
	}
}

func cursorDigest(n *jsonconfig.Node) (string, bool) {
	if n == nil {
		return "", true
	}

	v, ok := n.Text()
	if !ok || v == "" {
		return "", false
	}

	return artifact.Hash([]byte(v)), true
}

func pageCursors(root, result *jsonconfig.Node) (string, string, bool) {
	cursor := root.Get(mcpsnapshot.PageCursor)
	if params := root.Get("params"); params != nil {
		if params.Kind != jsonconfig.KindObject || cursor != nil {
			return "", "", false
		}

		cursor = params.Get(mcpsnapshot.PageCursor)
	}

	current, ok := cursorDigest(cursor)

	next, valid := cursorDigest(result.Get("nextCursor"))
	if status := result.Get("resultType"); status != nil {
		value, _ := status.Text()
		if value != "complete" || next != "" {
			return "", "", false
		}
	}

	return current, next, ok && valid
}

func (c *catalogChain) add(f hostFile, u document.Unit, root *jsonconfig.Node, spec catalogSpec) string {
	result := root.Get("result")
	if root.Get("error") != nil || result == nil || result.Kind != jsonconfig.KindObject {
		return "catalog_invalid"
	}

	current, next, valid := pageCursors(root, result)
	if !valid {
		return "catalog_cursor_invalid"
	}

	if _, duplicate := c.pages[current]; duplicate {
		return "catalog_duplicate_page"
	}

	list := result.Get(spec.field)
	if list == nil || list.Kind != jsonconfig.KindArray {
		return "catalog_invalid"
	}

	if len(c.pages) >= maxMetadataRecords || len(list.Elements) > maxMetadataRecords-c.count {
		return "catalog_limit"
	}

	span, err := u.View.Original(list.Span)
	if err != nil {
		return "source_mapping"
	}

	page := report.CatalogPage{Source: f.ref(span), CursorSHA256: current, NextCursorSHA256: next, Entries: len(list.Elements)}
	c.pages[current] = catalogPage{page, list.Elements}
	c.count += len(list.Elements)

	return ""
}

func (c *catalogChain) resolve(parent string, spec catalogSpec) (report.CatalogEvidence, string) {
	if c == nil {
		return report.CatalogEvidence{}, "catalog_unresolved"
	}

	if c.problem != "" {
		return report.CatalogEvidence{}, c.problem
	}

	if c.complete == nil {
		evidence, problem := c.assemble(parent, spec)
		if problem != "" {
			c.problem = problem
			return report.CatalogEvidence{}, problem
		}

		c.complete = &evidence
	}

	return *c.complete, ""
}

func (c *catalogChain) assemble(parent string, spec catalogSpec) (report.CatalogEvidence, string) {
	seen, ids := map[string]bool{}, map[string]bool{}
	all := &jsonconfig.Node{Kind: jsonconfig.KindArray}
	out := report.CatalogEvidence{Method: spec.method, SnapshotSHA256: parent, Entries: c.count}

	cursor := ""
	for {
		if seen[cursor] {
			return report.CatalogEvidence{}, "catalog_cursor_cycle"
		}

		page, found := c.pages[cursor]
		if !found {
			return report.CatalogEvidence{}, "catalog_page_missing"
		}

		seen[cursor] = true

		for _, item := range page.entries {
			id, _ := item.Get(spec.identity).Text()
			if strings.TrimSpace(id) == "" || !validCatalogItem(item, spec) {
				return report.CatalogEvidence{}, "catalog_entry_invalid"
			}

			if ids[id] {
				return report.CatalogEvidence{}, "catalog_duplicate_entry"
			}

			ids[id] = true
		}

		all.Elements = append(all.Elements, page.entries...)
		out.Pages = append(out.Pages, page.evidence)

		cursor = page.evidence.NextCursorSHA256
		if cursor == "" {
			break
		}
	}

	if len(seen) != len(c.pages) {
		return report.CatalogEvidence{}, "catalog_orphan_page"
	}

	out.Source = out.Pages[0].Source
	out.ContentSHA256 = canonicalHash(all)

	return out, ""
}

func validCatalogItem(n *jsonconfig.Node, spec catalogSpec) bool {
	name, _ := n.Get("name").Text()
	if strings.TrimSpace(name) == "" || !optionalField(n, "title", jsonconfig.KindString) || !optionalField(n, "description", jsonconfig.KindString) {
		return false
	}

	if spec.capability == "resources" {
		return validResource(n, spec)
	}

	args := n.Get("arguments")
	if args == nil {
		return true
	}

	if args.Kind != jsonconfig.KindArray {
		return false
	}

	seen := map[string]bool{}

	for _, arg := range args.Elements {
		key, _ := arg.Get("name").Text()
		if strings.TrimSpace(key) == "" || seen[key] || !optionalField(arg, "required", jsonconfig.KindBool) || !optionalField(arg, "description", jsonconfig.KindString) {
			return false
		}

		seen[key] = true
	}

	return true
}

func validResource(n *jsonconfig.Node, spec catalogSpec) bool {
	if !optionalField(n, "mimeType", jsonconfig.KindString) || !optionalField(n, "annotations", jsonconfig.KindObject) {
		return false
	}

	if size := n.Get("size"); size != nil {
		if size.Kind != jsonconfig.KindNumber {
			return false
		}

		if _, err := strconv.ParseUint(size.String, 10, 64); err != nil {
			return false
		}
	}

	id, _ := n.Get(spec.identity).Text()
	if spec.identity == "uriTemplate" {
		return validTemplate(id)
	}

	return validURI(id)
}

var (
	uriLiterals = regexp.MustCompile(`^(?:[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=-]|%[A-Fa-f0-9]{2})*$`)
	uriVariable = regexp.MustCompile(`^(?:[a-zA-Z0-9_]|%[0-9A-Fa-f]{2})+(?:\.(?:[a-zA-Z0-9_]|%[0-9A-Fa-f]{2})+)*(?:\*|:[1-9][0-9]{0,3})?$`)
)

func validURI(id string) bool {
	if !uriLiterals.MatchString(id) || strings.Count(id, "#") > 1 {
		return false
	}

	u, err := url.Parse(id)
	if err != nil || !u.IsAbs() {
		return false
	}

	if u.Scheme == "http" || u.Scheme == "https" {
		return u.Hostname() != ""
	}

	return true
}

// Validate literal syntax and RFC 6570 expression structure without expanding
// variables. A template's eventual scheme and authority may both be dynamic.
func validTemplate(raw string) bool {
	if !strings.Contains(raw, "{") {
		return validURI(raw)
	}

	for {
		prefix, rest, found := strings.Cut(raw, "{")
		if !uriLiterals.MatchString(prefix) {
			return false
		}

		if !found {
			return true
		}

		expression, tail, closed := strings.Cut(rest, "}")
		if !closed || expression == "" {
			return false
		}

		if strings.ContainsAny(expression[:1], "+#./;?&") {
			expression = expression[1:]
		}

		for variable := range strings.SplitSeq(expression, ",") {
			if !uriVariable.MatchString(variable) {
				return false
			}
		}

		raw = tail
	}
}
