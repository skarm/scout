// Package envcompare compares captured environments and renders the resulting report.
package envcompare

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/skarm/scout"
	"github.com/skarm/scout/internal/capture/envsnapshot"
	"github.com/skarm/scout/internal/capture/ingest"
	"github.com/skarm/scout/internal/servicebudget"
	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"
)

// Input pairs a snapshot with the materialized path of each root ID.
type Input struct {
	Snapshot envsnapshot.Snapshot
	Paths    map[string]string
}

func (i Input) hasRootPaths() bool {
	if len(i.Paths) != len(i.Snapshot.Roots) {
		return false
	}

	for _, root := range i.Snapshot.Roots {
		if i.Paths[root.ID] == "" {
			return false
		}
	}

	return true
}

func validateInputs(previous, candidate Input) error {
	if !previous.hasRootPaths() || !candidate.hasRootPaths() {
		return errors.New("environment paths do not match snapshot root IDs")
	}

	if err := previous.Snapshot.Validate(); err != nil {
		return fmt.Errorf("invalid previous environment snapshot: %w", err)
	}

	if err := candidate.Snapshot.Validate(); err != nil {
		return fmt.Errorf("invalid candidate environment snapshot: %w", err)
	}

	return nil
}

type Options struct {
	Scan          scout.CompareOptions
	IncludeSource bool
}

type environmentRootChange struct {
	ID             string                       `json:"id"`
	Change         string                       `json:"change"`
	Report         report.Document              `json:"report"`
	Directories    []environmentDirectoryChange `json:"directories,omitempty"`
	BeforePath     string                       `json:"before_path,omitempty"`
	AfterPath      string                       `json:"after_path,omitempty"`
	Content        []snapshotContentChange      `json:"content_changes,omitempty"`
	OmittedChanges int                          `json:"omitted_changes,omitempty"`
}

type environmentDirectoryChange struct {
	Path   string `json:"path"`
	Change string `json:"change"`
}

// ComparisonSchema identifies the environment comparison report format.
const ComparisonSchema = "scout.environment-comparison/v1"

// Comparison is the versioned environment comparison report.
type Comparison struct {
	Schema              string                       `json:"schema"`
	Before              string                       `json:"before_sha256"`
	After               string                       `json:"after_sha256"`
	Decision            report.Decision              `json:"decision"`
	Code                int                          `json:"exit_code"`
	Roots               []environmentRootChange      `json:"roots"`
	Environment         *report.Document             `json:"environment,omitempty"`
	PreviousEnvironment *report.Document             `json:"previous_environment,omitempty"`
	Relationships       environmentRelationshipDelta `json:"relationships"`
}

// NamedTargets builds scan targets in stable root ID order.
func NamedTargets(paths map[string]string) []scout.Target {
	ids := slices.Sorted(maps.Keys(paths))

	targets := make([]scout.Target, 0, len(ids))
	for _, id := range ids {
		targets = append(targets, scout.Path(paths[id]))
	}

	return targets
}

func sortedUnion[A, B any](a map[string]A, b map[string]B) []string {
	keys := make([]string, 0, len(a))
	for key := range a {
		keys = append(keys, key)
	}

	for key := range b {
		if _, exists := a[key]; !exists {
			keys = append(keys, key)
		}
	}

	slices.Sort(keys)

	return keys
}

func comparisonContexts(ctx context.Context, roots int, old, current map[string]string) (int, context.Context, context.Context) {
	runs := roots
	if len(old) > 0 {
		runs++
	}

	if len(current) > 0 {
		runs++
	}

	previousCtx, nextCtx := ctx, ctx
	if len(old) > 0 {
		previousCtx = servicebudget.WithShare(ctx, roots, runs)
	}

	if len(current) > 0 {
		nextCtx = servicebudget.WithShare(ctx, runs-1, runs)
	}

	return runs, previousCtx, nextCtx
}

// Compare rescans both snapshots with the current scanner and policy, and
// computes their root, relationship and content changes.
func Compare(ctx context.Context, scanner *scout.Scanner, gate *policy.Gate, previousInput, candidateInput Input, options Options) (Comparison, error) {
	if err := (report.UpdateOptions{MaxChanges: options.Scan.MaxChanges}).Validate(); err != nil {
		return Comparison{}, err
	}

	if err := validateInputs(previousInput, candidateInput); err != nil {
		return Comparison{}, err
	}

	before, after := previousInput.Snapshot, candidateInput.Snapshot
	old, current := previousInput.Paths, candidateInput.Paths
	ctx = scout.WithoutSkillWorkflows(ingest.WithStableInputs(ctx, old, current))

	result := Comparison{Schema: ComparisonSchema, Before: before.Digest, After: after.Digest, Decision: report.Allow, Roots: []environmentRootChange{}}

	ids := sortedUnion(old, current)
	runs, previousCtx, nextCtx := comparisonContexts(ctx, len(ids), old, current)

	for i, id := range ids {
		runCtx := servicebudget.WithShare(ctx, i, runs)
		previous, candidate := old[id], current[id]
		change := report.SnapshotChangeUnchanged

		var run report.Run

		switch {
		case previous == "":
			change = report.SnapshotChangeAdded
			run, _ = scanner.Scan(runCtx, scout.Path(candidate))
		case candidate == "":
			change = report.SnapshotChangeRemoved
			run, _ = scanner.Scan(runCtx, scout.Path(previous))
		default:
			run, _ = scanner.Compare(runCtx, scout.Path(previous), scout.Path(candidate), options.Scan)
		}

		priorRoot, nextRoot := before.Root(id), after.Root(id)
		if err := checkRootRun(run, priorRoot, nextRoot); err != nil {
			return Comparison{}, err
		}

		prepared, err := report.Prepare(report.NewDocument(run, gate.Evaluate(run, time.Now().UTC())))
		if err != nil {
			return result, errors.New("environment comparison did not produce a valid report")
		}

		if change == report.SnapshotChangeUnchanged && !priorRoot.SameContent(nextRoot) {
			change = report.SnapshotChangeModified
		}

		if change == report.SnapshotChangeRemoved {
			// Findings in removed content are historical evidence, not candidate blockers.
			if prepared.State() != report.RunComplete {
				result.Code = 2
			}
		} else {
			result.addDecision(prepared)
		}

		root := environmentRootChange{ID: id, Change: change, Report: prepared.Snapshot()}
		if change != report.SnapshotChangeUnchanged {
			if result.Decision == report.Allow {
				result.Decision = report.Review
			}

			result.Code = max(1, result.Code)
		}

		result.Roots = append(result.Roots, root)
	}

	previous, err := scanSnapshotEnvironment(previousCtx, scanner, gate, previousInput)
	if err != nil {
		return result, err
	}

	next, err := scanSnapshotEnvironment(nextCtx, scanner, gate, candidateInput)
	if err != nil {
		return result, err
	}

	if previous.Valid() {
		doc := previous.Snapshot()
		result.PreviousEnvironment = &doc
	}

	if next.Valid() {
		doc := next.Snapshot()
		result.Environment = &doc
		result.addDecision(next)
	}

	result.Relationships = compareRelationships(result.PreviousEnvironment, result.Environment, old, current, options.Scan.MaxChanges)
	if result.Relationships.Completeness != report.Complete {
		result.Code = 2
		if result.Decision == report.Allow {
			result.Decision = report.Review
		}
	}

	result.describeContent(before, after, options)

	return result, nil
}

func (r *Comparison) addDecision(p report.PreparedDocument) {
	r.Code = max(r.Code, policy.PreparedCode(p))
	if p.Decision() == report.Block || r.Decision == report.Allow && p.Decision() == report.Review {
		r.Decision = p.Decision()
	}
}

func directoryChanges(before, after envsnapshot.Root, limit int) ([]environmentDirectoryChange, int) {
	directories := func(root envsnapshot.Root) map[string]struct{} {
		paths := map[string]struct{}{}

		for _, entry := range root.Entries {
			if entry.Directory {
				paths[entry.Path] = struct{}{}
			}
		}

		return paths
	}
	old, current := directories(before), directories(after)

	omitted := 0

	var changes []environmentDirectoryChange

	for _, path := range sortedUnion(old, current) {
		_, existed := old[path]
		_, exists := current[path]

		if existed == exists {
			continue
		}

		if len(changes) >= limit {
			omitted++
			continue
		}

		change := report.SnapshotChangeAdded
		if !exists {
			change = report.SnapshotChangeRemoved
		}

		changes = append(changes, environmentDirectoryChange{Path: path, Change: change})
	}

	return changes, omitted
}

func scanSnapshotEnvironment(ctx context.Context, scanner *scout.Scanner, gate *policy.Gate, input Input) (report.PreparedDocument, error) {
	if len(input.Paths) == 0 {
		return report.PreparedDocument{}, nil
	}

	run, _ := scanner.ScanEnvironment(ctx, NamedTargets(input.Paths))
	doc := report.NewDocument(run, gate.Evaluate(run, time.Now().UTC()))

	if err := CheckInspection(input.Snapshot, doc); err != nil {
		return report.PreparedDocument{}, err
	}

	prepared, err := report.Prepare(doc)
	if err != nil {
		return report.PreparedDocument{}, errors.New("environment analysis did not produce a valid report")
	}

	return prepared, nil
}
