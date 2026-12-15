package skillworkflow_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/analysis/analysisbudget"
	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/skillworkflow"
	"github.com/skarm/scout/internal/capture/artifact"
)

func TestWriteCheckStopReasons(t *testing.T) {
	const text = "Read only.\n\nSecond paragraph.\n"
	doc := document.Prepare(t.Context(), artifact.NewFile(artifact.SkillManifest, []byte(text), false))
	rule := skillworkflow.WriteCheck{}
	out, err := rule.Find(analysisbudget.WithLimit(t.Context(), 1), doc, 8)
	if err != check.ErrOperationLimit || out.Truncated { //nolint:errorlint // The engine requires an unwrapped quota stop.
		t.Fatalf("operation limit: result=%+v err=%v", out, err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := rule.Find(cancelled, doc, 8); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}

func TestWriteCheckReportsIncompleteMarkdown(t *testing.T) {
	text := "Read only.\n\n" + strings.Repeat("> ", 128) + "nested\n"
	doc := document.Prepare(t.Context(), artifact.NewFile(artifact.SkillManifest, []byte(text), false))
	out, err := (skillworkflow.WriteCheck{}).Find(t.Context(), doc, 8)
	if err == nil || err.Error() != "markdown_structure_limit" || out.Truncated {
		t.Fatalf("incomplete Markdown scan: result=%+v err=%v", out, err)
	}
}
