package environment

import (
	"maps"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/report"
)

type mcpCatalog struct {
	target, path string
	metadata     *report.MCPSnapshotMetadata
}

// Reuse the source-bound metadata that drives scout compare and join tools from
// validated catalogs with unique source labels.
func (b *builder) relateMCPCatalogs(targets []report.TargetResult, surfaces []Surface, index *factIndex) bool {
	catalogs, sources, ok := b.findMCPCatalogs(targets, surfaces)
	if !ok || !b.checkMCPAliasCoverage(index.mcpAliases, sources) {
		return false
	}

	for _, catalog := range catalogs {
		if !b.step() {
			return false
		}

		switch {
		case catalog.metadata == nil:
			b.mcpCatalogGap(report.EnvironmentMCPCatalogUnverified, catalog.target, catalog.path, nil)
		case sources[catalog.metadata.Identity.ValueSHA256] > 1:
			b.mcpCatalogGap(report.EnvironmentMCPCatalogAmbiguous, catalog.target, catalog.path, nil)
		}
	}

	for _, catalog := range catalogs {
		if catalog.metadata != nil && sources[catalog.metadata.Identity.ValueSHA256] == 1 && !b.collectMCPCatalogTools(catalog, index) {
			return false
		}
	}

	return true
}

func (b *builder) findMCPCatalogs(targets []report.TargetResult, surfaces []Surface) ([]mcpCatalog, map[string]int, bool) {
	var catalogs []mcpCatalog

	sources := map[string]int{}

	for i, target := range targets {
		seen := map[string]bool{}

		for _, file := range target.Analysis.Metadata.Files {
			if file.Format != "mcp-snapshot" || strings.HasPrefix(file.Path, report.ObjectPathPrefix) {
				continue
			}

			if !b.step() {
				return nil, nil, false
			}

			seen[file.Path] = true

			catalog := mcpCatalog{target: target.ID, path: file.Path}
			if file.Status == report.MetadataParsedSubset && len(file.Issues) == 0 && file.MCP != nil {
				catalog.metadata = file.MCP
				sources[file.MCP.Identity.ValueSHA256]++
			}

			catalogs = append(catalogs, catalog)
		}

		if target.State == report.RunComplete && target.Analysis.Metadata.Completeness == report.Complete {
			continue
		}

		var ok bool

		catalogs, ok = b.findUnverifiedMCPCatalogs(catalogs, target, surfaces[i].MCPSnapshotPaths, seen)
		if !ok {
			return nil, nil, false
		}
	}

	return catalogs, sources, true
}

func (b *builder) findUnverifiedMCPCatalogs(catalogs []mcpCatalog, target report.TargetResult, paths []string, seen map[string]bool) ([]mcpCatalog, bool) {
	for _, path := range paths {
		if !b.step() {
			return nil, false
		}

		if !seen[path] {
			catalogs = append(catalogs, mcpCatalog{target: target.ID, path: path})
			seen[path] = true
		}
	}

	for _, file := range target.Analysis.Artifact.Files {
		if !b.step() {
			return nil, false
		}

		if !seen[file.Path] && !strings.HasPrefix(file.Path, report.ObjectPathPrefix) && artifact.MCPSnapshotPath(file.Path) {
			catalogs = append(catalogs, mcpCatalog{target: target.ID, path: file.Path})
		}
	}

	return catalogs, true
}

func (b *builder) checkMCPAliasCoverage(bySource map[string][]fact, sources map[string]int) bool {
	for _, source := range slices.Sorted(maps.Keys(bySource)) {
		if !b.step() {
			return false
		}

		aliases := bySource[source]
		matches := sources[source]

		var code string

		switch {
		case matches == 0:
			code = report.EnvironmentMCPCatalogMissing
		case matches > 1 || len(aliases) > 1:
			code = report.EnvironmentMCPCatalogAmbiguous
		default:
			continue
		}

		for _, alias := range aliases {
			if !b.step() {
				return false
			}

			b.mcpCatalogGap(code, alias.target, alias.Source.Path, &alias.Source)
		}
	}

	return true
}

func (b *builder) collectMCPCatalogTools(c mcpCatalog, index *factIndex) bool {
	for _, tool := range c.metadata.Tools {
		if !b.step() {
			return false
		}

		for _, field := range tool.Fields {
			if field.Name == "name" {
				item := fact{target: c.target, SurfaceFact: SurfaceFact{
					Kind: report.EnvironmentToolIdentifier, Value: tool.NameSHA256, Source: field.Source,
				}}
				if !b.identifiers(item, index) {
					return false
				}

				break
			}
		}
	}

	return true
}

func (b *builder) mcpCatalogGap(code, target, path string, source *report.SourceRef) {
	b.issue(code)

	if len(b.out.MCPCatalogGaps) >= report.MaxEnvironmentObservations {
		b.issue("mcp_catalog_gap_limit")
		return
	}

	b.out.MCPCatalogGaps = append(b.out.MCPCatalogGaps, report.EnvironmentMCPCatalogGap{
		Code: code, TargetID: target, Path: path, Source: source,
	})
}
