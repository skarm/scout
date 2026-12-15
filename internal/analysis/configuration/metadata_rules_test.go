package configuration_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/configuration"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
)

func TestMetadataQuotaOnlyReportsOmittedNodes(t *testing.T) {
	// Each array and its 8191 elements contribute 8192 nodes.
	block := "```json\n[" + strings.Repeat("0,", 8190) + "0]\n```\n"
	for _, extra := range []string{"", "```json\n{}\n```\n"} {
		text := strings.Repeat(block, 4) + extra
		doc := document.Prepare(t.Context(), artifact.NewFile("tools.md", []byte(text), false))
		for _, rule := range configuration.MetadataRules() {
			if !rule.AppliesTo(doc) {
				t.Fatal("expected JSON metadata units")
			}
			got, err := rule.Find(t.Context(), doc, 4)
			if extra == "" && err != nil || extra != "" && !errors.Is(err, check.ErrOperationLimit) || got.Truncated {
				t.Errorf("%s extra=%q: got %+v, err=%v", rule.Rule().ID, extra, got, err)
			}
		}
	}
}
