package dependencies

import (
	"context"
	"path"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/tsconfig"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/report"
)

// Entrypoints records which declared package targets are actually captured.
// A conditional export is a candidate, not evidence that the branch runs.
func Entrypoints(ctx context.Context, docs []document.File, addresses map[string]document.Address, a *report.Assessment, projects *tsconfig.Index) {
	present := make(map[document.Address]report.File, len(addresses))

	for _, doc := range docs {
		m := doc.Artifact().Metadata()
		if addr, ok := addresses[m.Path]; ok && m.Status == report.CaptureCaptured {
			if _, dup := present[addr]; dup {
				present[addr] = report.File{}
				continue
			}

			present[addr] = m
		}
	}

	for _, d := range docs {
		name := d.Artifact().Metadata().Path

		loc, ok := addresses[name]
		if !ok || path.Base(loc.Name) != "package.json" {
			continue
		}

		unit, root, _ := manifestTree(d, language.JSON)
		for _, key := range []string{"main", "bin", "exports"} {
			if n := root.Get(key); n != nil {
				entry(ctx, &unit, n, loc, name, key, present, a, projects)
			}
		}
	}
}

func entry(ctx context.Context, unit *document.Unit, n *jsonconfig.Node, loc document.Address, name, key string, present map[document.Address]report.File, a *report.Assessment, projects *tsconfig.Index) {
	if ctx.Err() != nil {
		return
	}

	for _, m := range n.Members {
		entry(ctx, unit, m.Value, loc, name, key, present, a, projects)
	}

	for _, child := range n.Elements {
		entry(ctx, unit, child, loc, name, key, present, a, projects)
	}

	value, ok := n.Text()
	if !ok {
		return
	}

	span, err := unit.View.Original(n.Span)
	if err != nil {
		a.Missing(report.AnalysisGap{Area: "capabilities", Reason: "entrypoint_coordinates_unknown", Path: name, Check: key, Review: true})
		return
	}

	if key == "exports" && !localExport(value) {
		a.Missing(report.AnalysisGap{Area: "capabilities", Reason: "unresolved_export_target", Path: name, Check: key, Start: span.Start, End: span.End, Review: true})
		return
	}

	target := path.Join(path.Dir(loc.Name), value)
	projects.SourceCandidates(loc, value, key, span.Start, span.End)

	output := present[document.Address{Name: target, Namespace: loc.Namespace}]
	if value != "" && !path.IsAbs(value) && target != ".." && !strings.HasPrefix(target, "../") && !strings.ContainsAny(value, "*\\") && output.SHA256 != "" {
		if len(a.BuildTargets) >= 1024 {
			a.Missing(report.AnalysisGap{Area: "capabilities", Reason: "build_target_limit", Path: name, Review: true})
			return
		}

		a.BuildTargets = append(a.BuildTargets, report.BuildTarget{Manifest: name, Field: key, Start: span.Start, End: span.End, Output: output.Path, SHA256: output.SHA256, Executable: output.Executable})
		a.Observe("capabilities", true)

		return
	}

	reason := "entrypoint_not_captured"
	if strings.Contains(value, "*") {
		reason = "dynamic_entrypoint"
	}

	a.Missing(report.AnalysisGap{Area: "capabilities", Reason: reason, Path: name, Check: key, Start: span.Start, End: span.End, Review: true})
}

func localExport(value string) bool {
	rel, ok := strings.CutPrefix(value, "./")
	if !ok || strings.ContainsAny(rel, "%?#\\") {
		return false
	}

	for part := range strings.SplitSeq(rel, "/") {
		if part == "" || part == ".." || part == "." || strings.EqualFold(part, "node_modules") {
			return false
		}
	}

	return true
}
