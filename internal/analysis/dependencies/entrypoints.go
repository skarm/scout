package dependencies

import (
	"context"
	"path"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/report"
)

// Entrypoints records which declared package targets are actually captured.
// A conditional export is a candidate, not evidence that the branch runs.
func Entrypoints(ctx context.Context, docs []document.File, addresses map[string]document.Address, a *report.Assessment) {
	present := make(map[document.Address]bool, len(addresses))
	for _, addr := range addresses {
		present[addr] = true
	}

	for _, d := range docs {
		name := d.Artifact().Metadata().Path

		loc, ok := addresses[name]
		if !ok || path.Base(loc.Name) != "package.json" {
			continue
		}

		_, root, _ := manifestTree(d, language.JSON)
		for _, key := range []string{"main", "bin", "exports"} {
			if n := root.Get(key); n != nil {
				entry(ctx, n, loc, name, key, present, a)
			}
		}
	}
}

func entry(ctx context.Context, n *jsonconfig.Node, loc document.Address, name, key string, present map[document.Address]bool, a *report.Assessment) {
	if ctx.Err() != nil {
		return
	}

	for _, m := range n.Members {
		entry(ctx, m.Value, loc, name, key, present, a)
	}

	for _, child := range n.Elements {
		entry(ctx, child, loc, name, key, present, a)
	}

	value, ok := n.Text()
	if !ok {
		return
	}

	target := path.Join(path.Dir(loc.Name), value)
	if !path.IsAbs(value) && !strings.ContainsAny(value, "*\\") && present[document.Address{Name: target, Namespace: loc.Namespace}] {
		a.Observe("capabilities", true)
		return
	}

	reason := "entrypoint_not_captured"
	if strings.Contains(value, "*") {
		reason = "dynamic_entrypoint"
	}

	a.Missing(report.AnalysisGap{Area: "capabilities", Reason: reason, Path: name, Check: key, Start: n.Span.Start, End: n.Span.End, Review: true})
}
