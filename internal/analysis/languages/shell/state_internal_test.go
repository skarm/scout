package shell

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/skarm/scout/internal/analysis/analysisbudget"
	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/shellsyntax"
)

func TestOperationLimitSurvivesFactReplay(t *testing.T) {
	doc := document.Prepare(t.Context(), artifact.NewFile("sample.sh", []byte("echo hello\n"), false))
	rule := shellCheck{kind: ruleSH003}
	direct, directErr := rule.Find(analysisbudget.WithLimit(t.Context(), 1), doc, 8)
	facts := check.NewFileLanguageFacts(map[string]int{ruleSH003: 8})
	Collect(analysisbudget.WithLimit(t.Context(), 1), doc, facts)

	bound := rule.WithLanguageFacts(check.LanguageFacts{"sample.sh": facts})
	replay, replayErr := bound.Find(t.Context(), doc, 8)
	for _, err := range []error{directErr, replayErr} {
		if err != check.ErrOperationLimit { //nolint:errorlint // The engine requires an unwrapped quota stop.
			t.Fatalf("expected standalone operation limit, got %v", err)
		}
	}

	if direct.Truncated || replay.Truncated {
		t.Fatal("operation quota was reported as a match limit")
	}
}

func TestShellObservationAndPatternStopReasons(t *testing.T) {
	const text = "cat > helper.sh <<'END'\necho first\nEND\nbash helper.sh\n"
	doc := document.Prepare(t.Context(), artifact.NewFile("sample.sh", []byte(text), false))
	recovery := RecoverGeneratedShellIn(t.Context(), doc.Units(), document.MaxRegions, document.MaxScanBytes)
	doc = doc.WithGeneratedShellExecutions(recovery.Executions, recovery.ExecutionLimited)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()

	for _, tc := range []struct {
		name string
		run  func(context.Context) (result, error)
	}{
		{"observe", func(ctx context.Context) (result, error) {
			return result{}, Observe(ctx, doc, Observers{})
		}},
		{"removal", func(ctx context.Context) (result, error) {
			return Patterns(ctx, doc, PatternOptions{Mode: PatternRemoval}, 8)
		}},
		{"download", func(ctx context.Context) (result, error) {
			return Patterns(ctx, doc, PatternOptions{Mode: PatternDownload}, 8)
		}},
		{"generated", func(ctx context.Context) (result, error) {
			return generatedShellExecutionCheck{}.Find(ctx, doc, 8)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := tc.run(analysisbudget.WithLimit(t.Context(), 0))
			if err != check.ErrOperationLimit || out.Truncated { //nolint:errorlint // The engine requires an unwrapped quota stop.
				t.Fatalf("operation limit: result=%+v err=%v", out, err)
			}
			if out, err := tc.run(cancelled); !errors.Is(err, context.Canceled) || out.Truncated {
				t.Fatalf("cancellation: result=%+v err=%v", out, err)
			}
		})
	}
}

func TestShellOperationLimitPreservesEarlierGap(t *testing.T) {
	gap := errors.New("incomplete command")
	walk := shellWalk{ctx: t.Context(), err: check.ErrOperationLimit, gap: gap}
	if err := walk.resultError(); !errors.Is(err, gap) || !errors.Is(err, check.ErrOperationLimit) {
		t.Fatalf("mixed stop lost a cause: %v", err)
	}
}

func TestReadOnlyFunctionScopesStayWithinBudget(t *testing.T) {
	parent := newShellState()
	for i := range 32 {
		parent.functions[strconv.Itoa(i)] = &shellsyntax.File{}
	}
	walk := shellWalk{ctx: t.Context()}
	for i := range 2048 {
		child := walk.cloneState(parent)
		if child == nil || child.functions["0"] != parent.functions["0"] {
			t.Fatalf("scope %d: inherited functions unavailable: %v", i, walk.err)
		}
	}
}

func BenchmarkReadOnlyFunctionScopes(b *testing.B) {
	parent := newShellState()
	for i := range 32 {
		parent.functions[strconv.Itoa(i)] = &shellsyntax.File{}
	}

	b.ReportAllocs()
	for b.Loop() {
		walk := shellWalk{ctx: b.Context()}
		for range 256 {
			child := walk.cloneState(parent)
			if child == nil || child.functions["0"] != parent.functions["0"] {
				b.Fatal("inherited function unavailable")
			}
		}
	}
}

func TestFunctionScopeWritesAreIsolated(t *testing.T) {
	walk := shellWalk{ctx: t.Context()}
	parent := newShellState()
	old := &shellsyntax.File{}
	parent.functions["print"] = old
	child := walk.cloneState(parent)
	sibling := walk.cloneState(parent)
	for _, scope := range []*shellState{child, parent} {
		body := &shellsyntax.File{}
		walk.command(&shellsyntax.Command{FunctionName: "print", FunctionBody: body}, scope, shellValue{})
		if walk.err != nil || scope.functions["print"] != body || sibling.functions["print"] != old || parent.functions["print"] == child.functions["print"] {
			t.Fatalf("function definition escaped its scope: %v", walk.err)
		}
	}
}

func TestFunctionCopyReservesBudgetBeforeWrite(t *testing.T) {
	parent := newShellState()
	old := &shellsyntax.File{}
	parent.functions["print"] = old
	walk := shellWalk{ctx: analysisbudget.WithLimit(t.Context(), 2)}
	child := walk.cloneState(parent)
	if child == nil {
		t.Fatal("scope creation failed")
	}
	walk.command(&shellsyntax.Command{FunctionName: "print", FunctionBody: &shellsyntax.File{}}, child, shellValue{})
	if walk.err == nil || !analysisbudget.Exhausted(walk.ctx) || parent.functions["print"] != old || child.functions["print"] != old {
		t.Fatal("write must stop before an unaffordable copy")
	}
}
