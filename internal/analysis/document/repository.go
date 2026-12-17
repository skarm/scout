package document

import (
	"context"

	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/report"
)

// RepositoryCache shares the parser budgets between selection and analysis.
type RepositoryCache struct {
	budget   parseBudget
	files    map[string]File
	registry parse.Registry
}

func NewRepositoryCache(registry parse.Registry) *RepositoryCache {
	return &RepositoryCache{registry: registry, files: map[string]File{}, budget: parseBudget{repository: true, host: report.HostAuto, consumed: map[string]int{}}}
}

func (c *RepositoryCache) Document(ctx context.Context, f artifact.File, member string) File {
	name := f.Metadata().Path
	if d, ok := c.files[name]; ok {
		return d
	}

	d := prepare(ctx, f, &c.budget, c.registry, member)
	c.files[name] = d

	return d
}
