package metadata

import (
	"context"
	"strings"
	"time"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/mcpsnapshot"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/report"
)

type (
	remoteKey   struct{ namespace, identity, method string }
	remoteIndex struct {
		asOf      time.Time
		pageRefs  int
		a         *report.Assessment
		snapshots map[remoteKey][]remoteSnapshot
		catalogs  map[remoteKey]*catalogChain
		servers   []remoteKey
	}
)

type remoteSnapshot struct {
	provenance          report.SnapshotProvenance
	capsHash, toolsHash string
	source              report.SourceRef
	doc                 mcpsnapshot.Document
}

func RemoteServers(ctx context.Context, docs []document.File, addresses map[string]document.Address, a *report.Assessment) {
	RemoteServersAt(ctx, docs, addresses, a, time.Time{})
}

// RemoteServersAt evaluates snapshot time claims against an explicit reference instant.
func RemoteServersAt(ctx context.Context, docs []document.File, addresses map[string]document.Address, a *report.Assessment, asOf time.Time) {
	idx := remoteIndex{asOf: asOf, a: a, snapshots: map[remoteKey][]remoteSnapshot{}, catalogs: map[remoteKey]*catalogChain{}}

	for _, d := range docs {
		m := d.Artifact().Metadata()

		addr, ok := addresses[m.Path]
		if !ok || m.Status != report.CaptureCaptured {
			continue
		}

		f := hostFile{d: d, addr: addr}
		for _, u := range d.Units() {
			if ctx.Err() != nil {
				return
			}

			tree, ok := u.Tree.(parse.JSONTree)
			if !ok || u.Origin != "file" || tree.Root == nil {
				continue
			}

			root := tree.Root
			idx.scopes(ctx, f, u, root)

			if u.Language == language.JSON && mcpsnapshot.HasSchema(root) {
				idx.snapshot(f, u, root)
				continue
			}

			if schema, _ := root.Get("schema").Text(); u.Language == language.JSON && schema == "scout.mcp-catalog/v1" {
				idx.catalog(f, u, root)
			}
		}
	}

	for i, key := range idx.servers {
		idx.link(&a.RemoteServers[i], key)
	}
}

func (idx *remoteIndex) config(f hostFile, u document.Unit, root *jsonconfig.Node) {
	for _, name := range []string{"mcpServers", "mcp_servers"} {
		servers := root.Get(name)
		if servers == nil {
			continue
		}

		for _, server := range servers.Members {
			for _, field := range []string{"url", "httpUrl", "serverUrl", "server_url", "sseUrl"} {
				node := server.Value.Get(field)
				if node == nil {
					continue
				}

				if len(idx.servers) >= maxMetadataRecords {
					idx.a.Missing(report.AnalysisGap{Area: "remote_mcp", Reason: "server_limit", Review: true})
					return
				}

				span, err := u.View.Original(node.Span)
				if err != nil {
					idx.a.Missing(report.AnalysisGap{Area: "remote_mcp", Reason: "source_mapping", Review: true})
					continue
				}

				v, _ := node.Text()

				digest := artifact.Hash([]byte(v))
				if v == "" || strings.ContainsAny(v, "{}$") {
					digest = ""
				}

				idx.servers = append(idx.servers, remoteKey{f.addr.Namespace, digest, ""})
				idx.a.RemoteServers = append(idx.a.RemoteServers, report.RemoteServer{Source: f.ref(span), URLSHA256: digest})
			}
		}
	}
}

func (idx *remoteIndex) link(server *report.RemoteServer, key remoteKey) {
	ref := server.Source
	gap := func(check, reason string) {
		idx.a.Missing(report.AnalysisGap{Area: "remote_mcp", Check: check, Reason: reason, Path: ref.Path, Start: ref.ByteStart, End: ref.ByteEnd, Review: true})
	}

	idx.a.Observe("remote_mcp", true)

	snaps := idx.snapshots[key]
	switch {
	case key.identity == "":
		gap("initialize", "dynamic_endpoint")
		return
	case len(snaps) == 0:
		gap("initialize", "snapshot_not_captured")
		return
	case len(snaps) > 1:
		gap("initialize", "snapshot_ambiguous")
		return
	}

	s := snaps[0]
	server.Snapshot = &s.source
	server.Tools = len(s.doc.List.Get("tools").Elements)

	idx.a.Observe("remote_mcp", true)

	p := s.provenance
	if p.Order == "invalid" || p.CapturedAtStatus == "invalid" || p.ExpiresAtStatus == "invalid" {
		gap("initialize", "snapshot_time_invalid")
	}

	switch p.Freshness {
	case "future":
		gap("initialize", "snapshot_future")
	case "expired":
		gap("initialize", "snapshot_expired")
	}

	server.Provenance = &p
	caps := s.doc.Initialize.Get("capabilities")
	server.CapabilitiesSHA256 = s.capsHash

	server.ToolsSHA256 = s.toolsHash
	if problem := capabilityProblem(caps.Get("tools"), server.Tools > 0); problem != "" {
		gap("tools/list", problem)
	}

	for _, spec := range catalogSpecs() {
		capNode := caps.Get(spec.capability)

		chain := idx.catalogs[remoteKey{key.namespace, s.source.SHA256, spec.method}]
		if problem := capabilityProblem(capNode, chain != nil); problem != "" {
			gap(spec.method, problem)
			continue
		}

		if capNode == nil {
			continue
		}

		evidence, problem := chain.resolve(s.source.SHA256, spec)
		if problem != "" {
			gap(spec.method, problem)
			continue
		}

		if len(evidence.Pages) > maxMetadataRecords-idx.pageRefs {
			gap(spec.method, "catalog_reference_limit")
			continue
		}

		idx.pageRefs += len(evidence.Pages)
		server.Catalogs = append(server.Catalogs, evidence)

		idx.a.Observe("remote_mcp", true)
	}

	gap("runtime", "remote_behavior_unknown")
}

type catalogSpec struct{ method, capability, field, identity string }

func catalogSpecs() []catalogSpec {
	return []catalogSpec{
		{"resources/list", "resources", "resources", "uri"},
		{"resources/templates/list", "resources", "resourceTemplates", "uriTemplate"},
		{"prompts/list", "prompts", "prompts", "name"},
	}
}

func (idx *remoteIndex) snapshot(f hostFile, u document.Unit, root *jsonconfig.Node) {
	if doc, err := mcpsnapshot.Inspect(root); err == nil {
		key := remoteKey{f.addr.Namespace, artifact.Hash([]byte(doc.Source.String)), ""}
		if span, err := u.View.Original(root.Span); err == nil {
			idx.snapshots[key] = append(idx.snapshots[key], remoteSnapshot{provenance: snapshotProvenance(doc, idx.asOf), source: f.ref(span), doc: doc, capsHash: canonicalHash(doc.Initialize.Get("capabilities")), toolsHash: canonicalHash(doc.List.Get("tools"))})
		}
	}
}

func (idx *remoteIndex) scopes(ctx context.Context, f hostFile, u document.Unit, root *jsonconfig.Node) {
	idx.config(f, u, root)

	for _, key := range []string{"projects", "profiles", "workspaces"} {
		scopes := root.Get(key)
		if scopes == nil {
			continue
		}

		for _, scope := range scopes.Members {
			if ctx.Err() != nil {
				return
			}

			idx.config(f, u, scope.Value)
		}
	}
}
