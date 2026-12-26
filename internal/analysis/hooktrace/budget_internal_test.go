package hooktrace

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/analysis/analysisbudget"
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

func TestCommonJSFrameCopiesRespectWorkBudget(t *testing.T) {
	for _, operation := range []string{"block", "function", "catch", "path-return"} {
		t.Run(operation, func(t *testing.T) {
			for _, quota := range []int{2, 4096} {
				walk := commonJSBudgetWalk(t.Context(), quota)
				bindings := commonJSBudgetBindings(64)
				view, err := source.NewView("x", []source.Span{{End: 1}})
				if err != nil {
					t.Fatal(err)
				}
				module := nodeHookModule{unit: document.Unit{View: view}}
				body := &scriptsyntax.Node{Kind: "statement_block", Field: "body"}
				parameter := &scriptsyntax.Node{Kind: "identifier", Start: 0, End: 1}
				fn := &scriptsyntax.Node{Kind: "function_declaration", Children: []*scriptsyntax.Node{{Kind: "formal_parameters", Field: "parameters", Children: []*scriptsyntax.Node{parameter}}, body}}
				switch operation {
				case "block":
					walk.inspectBlock(module, body, bindings, nil, 0)
				case "function":
					walk.inspectFunction(module, fn, nil, &bindings, nil, 0)
				case "catch":
					walk.inspectNode(module, &scriptsyntax.Node{Kind: "catch_clause", Children: []*scriptsyntax.Node{body}}, bindings, nil, 0)
				case "path-return":
					walk.pathReturn(module, nodeHookValue{fn: fn, scope: &bindings}, nodeHookValue{kind: nodeHookText, text: "ordinary"}, 0)
				}
				if quota == 2 {
					if !walk.trace.work.Stopped() || walk.reason != analysisbudget.LimitReached {
						t.Fatalf("%d bindings copied without admission: used=%d stopped=%v", len(bindings), walk.trace.work.Used(), walk.trace.work.Stopped())
					}
				} else if walk.trace.work.Stopped() || walk.trace.work.Used() < len(bindings) {
					t.Fatalf("healthy copy uncharged or stopped: used=%d", walk.trace.work.Used())
				}
				assertCommonJSBudgetBindings(t, bindings, 64)
				if len(walk.trace.sources.Paths) != 1 || walk.trace.sources.Paths[0].Target != "earlier.js" {
					t.Fatal("earlier accepted hook path lost")
				}
				if len(walk.active) != 0 {
					t.Fatal("copy failure leaked active call")
				}
			}
		})
	}
}

func TestCommonJSPredeclarationsAndMergesSpendWork(t *testing.T) {
	for _, operation := range []string{"predeclare", "merge"} {
		t.Run(operation, func(t *testing.T) {
			quota := 2
			if operation == "merge" {
				quota = 128
			}
			for _, limit := range []int{quota, 4096} {
				walk := commonJSBudgetWalk(t.Context(), limit)
				bindings := commonJSBudgetBindings(64)
				if operation == "merge" {
					walk.inspectConditional(nodeHookModule{}, &scriptsyntax.Node{Kind: "if_statement"}, nil, bindings, nil, 0)
				} else {
					var text strings.Builder
					block := &scriptsyntax.Node{Kind: "statement_block"}
					for i := range 64 {
						name := fmt.Sprintf("local_%d", i)
						start := text.Len()
						text.WriteString(name)
						text.WriteByte(' ')
						block.Children = append(block.Children, &scriptsyntax.Node{Kind: "function_declaration", Children: []*scriptsyntax.Node{{Kind: "identifier", Field: "name", Start: start, End: start + len(name)}}})
					}
					view, err := source.NewView(text.String(), []source.Span{{End: text.Len()}})
					if err != nil {
						t.Fatal(err)
					}
					walk.predeclare(nodeHookModule{unit: document.Unit{View: view}}, block, bindings)
				}
				if limit == quota {
					if !walk.trace.work.Stopped() || walk.reason != analysisbudget.LimitReached {
						t.Fatalf("%s work uncharged: used=%d", operation, walk.trace.work.Used())
					}
					assertCommonJSBudgetBindings(t, bindings, 64)
				} else if walk.trace.work.Stopped() || walk.trace.work.Used() < commonJSMinimumWork(operation, len(bindings)) {
					t.Fatalf("healthy traversal uncharged/stopped: used=%d", walk.trace.work.Used())
				}
			}
		})
	}
}

func TestCommonJSFrameCancellationPreservesState(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	walk := commonJSBudgetWalk(ctx, 4096)
	bindings := commonJSBudgetBindings(64)
	walk.inspectBlock(nodeHookModule{}, &scriptsyntax.Node{Kind: "statement_block"}, bindings, nil, 0)
	if !walk.trace.work.Stopped() || walk.reason != analysisbudget.Cancelled {
		t.Fatal("empty block ignored cancellation")
	}
	assertCommonJSBudgetBindings(t, bindings, 64)
	retry := commonJSBudgetWalk(t.Context(), 4096)
	retry.inspectBlock(nodeHookModule{}, &scriptsyntax.Node{Kind: "statement_block"}, bindings, nil, 0)
	if retry.trace.work.Stopped() || retry.trace.work.Used() < len(bindings) {
		t.Fatal("independent retry failed or uncharged")
	}
}

type budgetNodeWalk struct {
	*nodeHookWalk
	reason analysisbudget.StopReason
}

func (w *budgetNodeWalk) BudgetStopped(reason analysisbudget.StopReason) {
	w.reason = reason
}

func commonJSBudgetWalk(ctx context.Context, operations int) *budgetNodeWalk {
	walk := &budgetNodeWalk{}
	work := &analysisbudget.Sequence{
		Context:  ctx,
		Limit:    operations,
		Observer: walk,
	}
	trace := &Tracer{work: work, sources: Sources{Paths: []Path{{Target: "earlier.js"}}}}
	walk.nodeHookWalk = &nodeHookWalk{hookSourceWalk: &hookSourceWalk{trace: trace}, active: map[nodeHookCall]bool{}}

	return walk
}

func commonJSBudgetBindings(count int) nodeHookBindings {
	bindings := make(nodeHookBindings)
	for i := range count {
		bindings.bind(fmt.Sprintf("local_%d", i), nodeHookValue{kind: nodeHookText, text: "ordinary"})
	}
	return bindings
}

func assertCommonJSBudgetBindings(t *testing.T, bindings nodeHookBindings, count int) {
	t.Helper()
	if len(bindings) != count {
		t.Fatal("partial state published")
	}
	for _, value := range bindings {
		if value.kind != nodeHookText || value.text != "ordinary" {
			t.Fatal("original cell changed")
		}
	}
}

func TestCommonJSCellMergeAdmissionIsAtomic(t *testing.T) {
	for _, quota := range []int{63, 64} {
		bindings := commonJSBudgetBindings(64)
		left, right := map[*nodeHookValue]*nodeHookValue{}, map[*nodeHookValue]*nodeHookValue{}
		for i := range 64 {
			cell := bindings[fmt.Sprintf("local_%d", i)]
			branch := left
			if i >= 32 {
				branch = right
			}
			branch[cell] = &nodeHookValue{}
		}
		walk := commonJSBudgetWalk(t.Context(), quota)
		walk.mergeCells(left, right)
		if quota == 63 {
			if !walk.trace.work.Stopped() || walk.reason != analysisbudget.LimitReached {
				t.Fatal("merge exceeded quota")
			}
			assertCommonJSBudgetBindings(t, bindings, 64)
			walk = commonJSBudgetWalk(t.Context(), 64)
			walk.mergeCells(left, right)
		}
		if walk.trace.work.Stopped() || walk.trace.work.Used() != 64 {
			t.Fatal("exact merge admission failed")
		}
		for _, cell := range bindings {
			if cell.kind != nodeHookUnknown {
				t.Fatal("admitted merge lost invalidation")
			}
		}
	}
	bindings := commonJSBudgetBindings(1)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	walk := commonJSBudgetWalk(ctx, 64)
	walk.mergeCells(map[*nodeHookValue]*nodeHookValue{bindings["local_0"]: {}}, nil)
	assertCommonJSBudgetBindings(t, bindings, 1)
	if walk.reason != analysisbudget.Cancelled {
		t.Fatal("merge ignored cancellation")
	}
}

func TestCommonJSShallowFrameRetainsOuterCells(t *testing.T) {
	bindings := commonJSBudgetBindings(2)
	walk := commonJSBudgetWalk(t.Context(), 2)
	child, ok := walk.cloneBindings(bindings)
	if !ok || walk.trace.work.Used() != 2 {
		t.Fatal("exact clone admission failed")
	}
	child.invalidate("local_0")
	child.bind("local_1", nodeHookValue{})
	if bindings["local_0"].kind != nodeHookUnknown || bindings["local_1"].kind != nodeHookText {
		t.Fatal("outer cells or local shadowing changed")
	}
}

func commonJSMinimumWork(operation string, names int) int {
	if operation == "merge" {
		return 4 * names
	}
	return 2 * names
}

type stopReasons []analysisbudget.StopReason

func (r *stopReasons) BudgetStopped(reason analysisbudget.StopReason) {
	*r = append(*r, reason)
}

func TestShellHookBranchesRespectRemainingGraphWork(t *testing.T) {
	var declarations strings.Builder
	for i := range 32 {
		fmt.Fprintf(&declarations, "name%d() { :; }\n", i)
	}

	for _, tc := range []struct {
		name      string
		remaining int
		partial   bool
	}{
		{"limited", 8, true},
		{"sufficient", 1024, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reasons stopReasons
			work := &analysisbudget.Sequence{
				Context: t.Context(), Limit: 500_000,
				Observer: &reasons,
			}
			walk := hookSourceWalk{trace: &Tracer{work: work}}
			file := &File{Meta: report.File{Path: "setup.sh"}}
			run := func(text string, state hookSourceState) hookSourceState {
				tree, err := shellsyntax.ParseDeclarations(work.Context, text)
				if err != nil {
					t.Fatal(err)
				}
				view, err := source.NewView(text, []source.Span{{End: len(text)}})
				if err != nil {
					t.Fatal(err)
				}
				return walk.commands(file, view, tree, state, nil, false)
			}

			parent := run(declarations.String(), hookSourceState{})
			if len(parent.functions) != 32 || work.Stopped() {
				t.Fatalf("setup retained %d definitions, stopped=%v", len(parent.functions), work.Stopped())
			}
			work.Limit = work.Used() + tc.remaining
			result := run("[ -z '' ] && [ -z '' ]\n", parent)
			if work.Stopped() != tc.partial || result.traceBlocked != tc.partial {
				t.Fatalf("stopped=%v blocked=%v issues=%v", work.Stopped(), result.traceBlocked, reasons)
			}
			if tc.partial {
				if len(reasons) != 1 || reasons[0] != analysisbudget.LimitReached {
					t.Fatalf("unexpected issues %v", reasons)
				}
			} else if len(reasons) != 0 || len(result.functions) != 32 {
				t.Fatalf("lost definitions or unexpected issue: %d, %v", len(result.functions), reasons)
			}
			if len(parent.functions) != 32 {
				t.Fatalf("branch modified parent: %d definitions", len(parent.functions))
			}
		})
	}
}

func TestShellHookJoinReservesWorkBeforeChangingBindings(t *testing.T) {
	for _, limit := range []int{1, 64} {
		work := &analysisbudget.Sequence{Context: t.Context(), Limit: limit}
		walk := hookSourceWalk{trace: &Tracer{work: work}}
		left := walk.commands(nil, source.View{}, nil, hookSourceState{vars: map[string]string{"stable": "one", "left": "two"}}, nil, false)
		right := walk.commands(nil, source.View{}, nil, hookSourceState{vars: map[string]string{"stable": "one", "right": "three"}}, nil, false)
		joined := left.join(right)
		if limit == 1 {
			if !work.Stopped() || !joined.traceBlocked || left.vars["left"] != "two" || right.vars["right"] != "three" {
				t.Fatalf("failed join changed bindings or remained live: left=%v right=%v", left.vars, right.vars)
			}
			continue
		}
		if work.Stopped() || joined.traceBlocked || len(joined.vars) != 1 || joined.vars["stable"] != "one" {
			t.Fatalf("healthy join lost the shared binding: %v", joined.vars)
		}
	}
}

func TestPreloadedFunctionBranchIsolation(t *testing.T) {
	work := &analysisbudget.Sequence{Context: t.Context(), Limit: 100}
	state := hookSourceState{work: work, functions: map[string][]hookSourceFunction{"original": nil}}
	child := state.clone()
	if !child.prepareFunctionWrite() {
		t.Fatal("function map copy failed")
	}
	child.functions["added"] = nil
	if state.hasFunction("added") {
		t.Error("adding a function to a branch mutated its parent")
	}
	other := hookSourceState{work: work, functions: map[string][]hookSourceFunction{"other": nil}}
	if joined := state.join(other); !joined.hasFunction("other") {
		t.Error("join discarded an unversioned function binding")
	}
}

func TestFunctionBranchIsolation(t *testing.T) {
	work := &analysisbudget.Sequence{Context: t.Context(), Limit: 5000}
	walk := hookSourceWalk{trace: &Tracer{work: work}}
	run := func(script string, state hookSourceState) hookSourceState {
		t.Helper()
		tree, err := shellsyntax.ParseDeclarations(t.Context(), script)
		if err != nil {
			t.Fatal(err)
		}
		view, err := source.NewView(script, []source.Span{{End: len(script)}})
		if err != nil {
			t.Fatal(err)
		}
		return walk.commands(&File{}, view, tree, state, nil, false)
	}

	var declarations strings.Builder
	for i := range 64 {
		fmt.Fprintf(&declarations, "task%d() { :; }\n", i)
	}
	parent := run(declarations.String(), hookSourceState{})
	before := work.Used()
	left, right := parent.clone(), parent.clone()
	if left.join(right).traceBlocked || work.Used()-before >= 64 {
		t.Fatal("unchanged branches traversed all definitions")
	}
	left = run("task1() { true; }\nother() { :; }", left)
	joined := left.clone().join(right)
	if len(joined.functions["task1"]) != 2 || !joined.hasFunction("other") || len(joined.functions["other"]) != 0 {
		t.Fatal("branch choices were lost")
	}
	if len(left.functions["other"]) != 1 || right.hasFunction("other") || parent.hasFunction("other") {
		t.Fatal("function definition escaped its branch")
	}
	work.Limit = work.Used() + 8
	failed := run("extra() { :; }", parent.clone())
	if !work.Stopped() || !failed.traceBlocked || parent.hasFunction("extra") {
		t.Fatal("copy on write exceeded budget or changed parent")
	}
}

func TestBindingBranchIsolation(t *testing.T) {
	work := &analysisbudget.Sequence{Context: t.Context(), Limit: 2000}
	parent := hookSourceState{work: work}
	for i := range 64 {
		name := fmt.Sprintf("key%d", i)
		parent.bindValue(name, "1", true)
		parent.markDecimal(name)
	}
	before := work.Used()
	left, right := parent.clone(), parent.clone()
	if left.join(right).traceBlocked || work.Used()-before >= 64 {
		t.Fatal("unchanged branches traversed all bindings")
	}
	left.bindValue("key0", "value", true)
	joined := left.clone().join(right)
	if _, known := joined.vars["key0"]; known || joined.kinds["key0"].kind != 0 || joined.vars["key1"] != "1" {
		t.Fatal("divergent binding survived the join or stable binding lost")
	}
	if left.vars["key0"] != "value" || right.vars["key0"] != "1" || parent.kinds["key0"].kind != hookDecimalScalar {
		t.Fatal("write leaked into sibling state")
	}
	work.Limit = work.Used() + 8
	right.bindValue("key1", "", false)
	if !work.Stopped() || !right.traceBlocked || parent.vars["key1"] != "1" {
		t.Fatal("failed copy changed parent or left branch active")
	}
}

func TestLocalDeclarationsStopOnBindingCopyFailure(t *testing.T) {
	tree, err := shellsyntax.ParseDeclarations(t.Context(), "local first=1 second=2")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"declaration", "loop"} {
		t.Run(mode, func(t *testing.T) {
			work := &analysisbudget.Sequence{Context: t.Context(), Limit: 8}
			parent := hookSourceState{work: work, locals: map[string]hookSourceLocal{}, explicitBash: true}
			parent.bindValue("first", "old", true)
			state := parent.clone()
			work.Limit = work.Used()
			if mode == "loop" {
				effects := hookLoopEffects{writes: []string{"first"}, locals: []string{"second"}}
				effects.forgetWrites(&state)
			} else {
				walk := hookSourceWalk{trace: &Tracer{work: work}}
				walk.bindLocals(tree.Statements[0].Commands[0], &state)
			}
			if !work.Stopped() || !state.traceBlocked || state.locals != nil || parent.vars["first"] != "old" || len(parent.locals) != 0 {
				t.Fatal("a refused binding copy must block the child and preserve the parent")
			}
		})
	}
}

func TestLocalBudgetCountsDistinctBindings(t *testing.T) {
	work := &analysisbudget.Sequence{Context: t.Context(), Limit: 4096}
	walk := hookSourceWalk{trace: &Tracer{work: work}}
	state := hookSourceState{work: work, locals: map[string]hookSourceLocal{}, explicitBash: true}
	for i := range maxHookLocals {
		state.locals[fmt.Sprintf("local%d", i)] = hookSourceLocal{}
	}

	state.bindValue("local0", "previous", true)

	parse := func(text string) *shellsyntax.File {
		t.Helper()

		tree, err := shellsyntax.ParseDeclarations(t.Context(), text)
		if err != nil {
			t.Fatal(err)
		}

		return tree
	}

	cmd := parse("local local0=new").Statements[0].Commands[0]
	if !walk.bindLocals(cmd, &state) || state.vars["local0"] != "new" || len(state.locals) != maxHookLocals {
		t.Error("existing local could not be replaced at capacity")
	}

	if !walk.hookReadLoopWrites(parse("local local0"), &hookLoopEffects{}, state, "") {
		t.Error("loop lost a local redeclared at capacity")
	}

	before := state.vars["local0"]
	cmd = parse("local local0=lost extra=1").Statements[0].Commands[0]
	if walk.bindLocals(cmd, &state) || state.vars["local0"] != before || len(state.locals) != maxHookLocals {
		t.Error("overflow should not publish partial assignments")
	}

	delete(state.locals, "local1")
	if !walk.hookReadLoopWrites(parse("local fresh\nlocal fresh"), &hookLoopEffects{}, state, "") {
		t.Error("loop counted a repeated declaration twice")
	}

	if walk.hookReadLoopWrites(parse("local fresh\nlocal extra"), &hookLoopEffects{}, state, "") {
		t.Error("loop exceeded the binding budget")
	}
}

func TestLocalJoinBudget(t *testing.T) {
	work := &analysisbudget.Sequence{Context: t.Context(), Limit: 4096}
	left := hookSourceState{work: work, locals: map[string]hookSourceLocal{}}
	right := hookSourceState{work: work, locals: map[string]hookSourceLocal{}}
	for i := range maxHookLocals {
		left.locals[fmt.Sprintf("local%d", i)] = hookSourceLocal{}
	}

	right.locals["local0"] = hookSourceLocal{}
	if joined := left.clone().join(right.clone()); joined.lookupUnknown || len(joined.locals) != maxHookLocals || joined.locals["local0"].maybe {
		t.Fatal("join rejected a shared binding at capacity")
	}

	right.locals["extra"] = hookSourceLocal{}
	for _, joined := range []hookSourceState{left.clone().join(right.clone()), right.clone().join(left.clone())} {
		if !joined.lookupUnknown || joined.locals != nil {
			t.Errorf("join retained %d locals after overflow", len(joined.locals))
		}
	}
}

func TestDiagnosticLimitCountsDistinctGaps(t *testing.T) {
	limits := 0
	trace := New(&analysisbudget.Sequence{}, report.ShellHookRoot{}, 1, func() { limits++ })
	walk := hookSourceWalk{trace: trace}
	first := report.SourceRef{Path: "one.sh"}
	walk.gap(first, "missing", "not captured")
	walk.gap(first, "missing", "not captured")
	if gaps := trace.Sources().Diagnostics; limits != 0 || len(gaps) != 1 || gaps[0].Path != first.Path {
		t.Fatalf("duplicate gap: limits=%d diagnostics=%+v", limits, gaps)
	}

	walk.gap(report.SourceRef{Path: "two.sh"}, "missing", "not captured")
	if gaps := trace.Sources().Diagnostics; limits != 1 || len(gaps) != 1 || gaps[0].Path != first.Path {
		t.Fatalf("distinct gap: limits=%d diagnostics=%+v", limits, gaps)
	}
}
