package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/skarm/scout/internal/analysis/update"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/capture/rootfs"
	"github.com/skarm/scout/internal/commands/output"
	"github.com/skarm/scout/internal/distribution/attestation"
	"github.com/skarm/scout/internal/repostate"
	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"
)

func readRecord(name string, inputs []string) (repostate.Record, error) {
	data, err := readTrusted(name, inputs, repostate.MaxBytes)
	if err != nil {
		return repostate.Record{}, errors.New("cannot read operator state outside the project")
	}

	return repostate.Parse(data)
}

func inspectRecord(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		return usageError(stderr, "state inspect FILE")
	}

	record, err := readRecord(args[0], nil)
	if err != nil {
		return usageError(stderr, err.Error())
	}

	if err = writeStructured(stdout, "json", record); err != nil {
		return 2
	}

	return 0
}

func (r *request) prepareRecord(outputs []destination) error {
	p := &r.repo
	if p.approve && (len(outputs) != 1 || outputs[0].path != "") {
		return errors.New("approval does not publish reports")
	}

	paths := []string{p.save, p.approved}
	for _, out := range outputs {
		paths = append(paths, out.path)
	}

	if p.history != "" {
		dir, err := resolveHistoryDirectory(p.history)
		if err != nil {
			return err
		}

		p.history = dir

		id := make([]byte, receiptIDBytes)
		if _, err := rand.Read(id); err != nil {
			return err
		}

		p.runID = hex.EncodeToString(id)
		p.receipt = filepath.Join(p.history, p.runID+receiptSuffix)
		paths = append(paths, p.receipt)
	}

	_, err := output.ValidateAll(paths, r.protectedInputs())

	return err
}

func writeNewRecord(ctx context.Context, name string, inputs []string, v any) error {
	data, err := json.Marshal(v)
	if err != nil || len(data) > repostate.MaxBytes {
		return errors.New("record cannot be encoded within size limit")
	}

	return writeNewRepositoryFile(ctx, name, inputs, data)
}

func (r *request) approveRecord(ctx context.Context, fresh repostate.Record, stdout io.Writer) error {
	p := r.repo

	candidate, err := readRecord(p.candidate, r.targets)
	if err != nil {
		return err
	}

	approved, err := candidate.Approve(p.expected, fresh)
	if err != nil {
		return err
	}

	name, err := output.Validate(p.approved, r.protectedInputs())
	if err != nil {
		return err
	}

	lock, err := output.Validate(name+repositoryLockSuffix, r.protectedInputs())
	if err != nil {
		return err
	}

	if err = os.Mkdir(lock, repositoryLockMode); err != nil {
		return errors.New("state update locked")
	}
	defer func() { _ = os.Remove(lock) }()

	_, statErr := os.Lstat(name)

	create := errors.Is(statErr, os.ErrNotExist)
	if !create || p.previous != "" {
		old, readErr := readRecord(name, r.targets)
		if readErr != nil || !old.Approved || old.Project != p.project || old.Digest != p.previous {
			return errors.New("previous approved digest mismatch")
		}
	}

	data, err := json.Marshal(approved)
	if err != nil || len(data) > repostate.MaxBytes {
		return errors.New("approval exceeds size limit")
	}

	render := func(w io.Writer) error { _, err := w.Write(data); return err }
	if create {
		err = output.CreateNew(ctx, name, render)
	} else {
		err = output.Write(ctx, name, r.protectedInputs(), render)
	}

	if err != nil {
		return err
	}

	_, err = fmt.Fprintln(stdout, approved.Digest)

	return err
}

func (r *request) trustedApproval(ctx context.Context) (repostate.Record, error) {
	p := r.repo
	if p.stateKey == "" {
		return readRecord(p.state, r.targets)
	}

	var zero repostate.Record

	data, err := readTrusted(p.state, r.targets, repostate.MaxBytes)
	if err != nil {
		return zero, err
	}

	key, err := readTrusted(p.stateKey, r.targets, attestation.MaxTrustedKeyBytes)
	if err != nil {
		return zero, err
	}

	const maxApprovalEnvelopeBytes = 1 << 20

	envelope, err := readTrusted(p.stateEnvelope, r.targets, maxApprovalEnvelopeBytes)
	if err != nil {
		return zero, err
	}

	result, err := attestation.Verify(ctx, key, envelope, attestation.Artifact{Name: "scout.repository-state/v1/" + p.project, SHA256: artifact.Hash(data)})
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return zero, err
	}

	if err != nil || !result.Verified {
		return zero, errors.New("invalid portable approval signature or subject")
	}

	return repostate.Parse(data)
}

func (r *request) evaluateRecord(ctx context.Context, run report.Run, gate *policy.Gate) (report.Document, error) {
	now := time.Now().UTC()

	if r.repo.bundle.sourcePath() != "" {
		if err := report.ValidateSealedRun(run); err != nil {
			return report.Document{}, err
		}

		if err := r.repo.bundle.apply(&run); err != nil {
			return report.Document{}, err
		}

		var err error

		run, err = report.SealRun(run)
		if err != nil {
			return report.Document{}, err
		}
	}

	if r.repo.state != "" {
		if err := report.ValidateSealedRun(run); err != nil {
			return report.Document{}, err
		}

		previous, approvalErr := r.bindApproval(ctx, &run, gate, now)
		if approvalErr != nil {
			if run.State == report.RunComplete {
				run.State = report.RunIncomplete
			}

			run.Problems = append(run.Problems, report.Problem{Code: "repository_state_unverified", Phase: "evaluate", Message: "Repository approval could not be verified."})
		}

		sealed, err := report.SealRun(run)
		if err != nil {
			return report.Document{}, err
		}

		if approvalErr != nil {
			return report.NewDocument(sealed, gate.Evaluate(sealed, now)), approvalErr
		}

		run = sealed
		gate = gate.WithRepositoryApproval(previous)
	}

	return report.NewDocument(run, gate.Evaluate(run, now)), nil
}

type repositoryReceipt struct {
	Adapter  string          `json:"adapter"`
	Schema   string          `json:"schema"`
	Project  string          `json:"project"`
	ID       string          `json:"id"`
	Finished string          `json:"finished"`
	Contract string          `json:"contract"`
	Policy   string          `json:"policy"`
	Rules    string          `json:"rules"`
	Snapshot string          `json:"snapshot"`
	Previous string          `json:"previous,omitempty"`
	State    report.State    `json:"state"`
	Decision report.Decision `json:"decision"`
	Reasons  []string        `json:"reasons"`
	when     time.Time
}

const (
	receiptSchema     = "scout.repository-receipt/v1"
	receiptSuffix     = ".receipt.json"
	receiptIDBytes    = 16
	maxReceiptBytes   = 8 << 10
	maxHistoryEntries = 1024
	historyLockName   = ".scout-history" + repositoryLockSuffix
)

func (r *request) saveRecords(ctx context.Context, d report.Document) error {
	if r.repo.save == "" && r.repo.receipt == "" {
		return nil
	}

	record := repostate.Candidate(d)
	if r.repo.save != "" {
		if err := writeNewRecord(ctx, r.repo.save, r.protectedInputs(), record); err != nil {
			return err
		}
	}

	if r.repo.receipt == "" {
		return nil
	}

	receipt := repositoryReceipt{Adapter: record.Adapter, Schema: receiptSchema, Project: r.repo.project, ID: r.repo.runID, Finished: time.Now().UTC().Format(time.RFC3339Nano), Contract: record.Plan, Policy: record.Policy, Rules: record.Engine.RulepackDigest, Snapshot: record.Snapshot, State: record.State, Decision: record.Decision, Reasons: record.Reasons}
	if repo := d.Run.Targets[0].Analysis.Repository; repo != nil {
		receipt.Previous = repo.Previous
	}

	// Serialize the capacity check and publication across Scout processes.
	lock := filepath.Join(r.repo.history, historyLockName)
	if err := lockHistory(ctx, lock); err != nil {
		return fmt.Errorf("cannot lock history directory: %w", err)
	}
	defer func() { _ = os.Remove(lock) }()

	if _, err := historyEntries(ctx, r.repo.history, maxHistoryEntries-1); err != nil {
		return err
	}

	return writeNewRecord(ctx, r.repo.receipt, r.protectedInputs(), receipt)
}

func readReceipt(path string) (repositoryReceipt, error) {
	var v repositoryReceipt

	err := readTrustedJSON(path, nil, maxReceiptBytes, &v)
	if err != nil || v.Schema != receiptSchema || v.Adapter != report.RepositoryAdapter || v.Project == "" || len(v.ID) != receiptIDBytes*2 || v.ID+receiptSuffix != filepath.Base(path) {
		return v, errors.New("invalid receipt identity")
	}

	if _, err = hex.DecodeString(v.ID); err != nil {
		return v, err
	}

	if v.Decision != report.Allow && v.Decision != report.Review && v.Decision != report.Block || v.State != report.RunComplete && (v.Decision == report.Allow || v.State != report.RunIncomplete && v.State != report.RunCancelled && v.State != report.RunFailed) {
		return v, errors.New("invalid receipt decision")
	}

	v.when, err = report.ParseTimestamp(v.Finished)

	return v, err
}

func lockHistory(ctx context.Context, lock string) error {
	const (
		lockTimeout   = 2 * time.Second
		retryInterval = 10 * time.Millisecond
	)

	wait, cancel := context.WithTimeout(ctx, lockTimeout)
	defer cancel()

	for {
		if err := os.Mkdir(lock, repositoryLockMode); !errors.Is(err, os.ErrExist) {
			return err
		}

		select {
		case <-wait.Done():
			return wait.Err()
		case <-time.After(retryInterval):
		}
	}
}

func resolveHistoryDirectory(name string) (string, error) {
	dir, err := rootfs.Resolve(name)
	if err != nil {
		return "", err
	}

	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return "", errors.New("history requires an existing directory")
	}

	return dir, nil
}

func historyEntries(ctx context.Context, dir string, limit int) ([]os.DirEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	root, err := rootfs.Open(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	file, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	var names []os.DirEntry

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		batch, err := file.ReadDir(128)
		for _, entry := range batch {
			if !strings.HasSuffix(entry.Name(), receiptSuffix) {
				continue
			}

			if len(names) >= limit {
				return nil, fmt.Errorf("history limit of %d receipts reached; select a new history directory", maxHistoryEntries)
			}

			names = append(names, entry)
		}

		if errors.Is(err, io.EOF) {
			return names, nil
		}

		if err != nil {
			return nil, err
		}
	}
}

func repositoryHistory(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("state history", flag.ContinueOnError)
	fs.SetOutput(stderr)
	history := fs.String(flagHistoryDir, "", "existing receipt directory")

	project := fs.String(flagProjectID, "", "operator project identifier")
	if err := parseFlags(fs, args); err != nil {
		return requestError(err, stderr)
	}

	if fs.NArg() != 0 {
		return usageError(stderr, "unexpected positional argument")
	}

	dir, err := resolveHistoryDirectory(*history)
	if err != nil {
		return usageError(stderr, err.Error())
	}

	names, err := historyEntries(ctx, dir, maxHistoryEntries)
	if err != nil {
		return usageError(stderr, err.Error())
	}

	records := []repositoryReceipt{}

	for _, entry := range names {
		if ctx.Err() != nil {
			return 2
		}

		v, readErr := readReceipt(filepath.Join(dir, entry.Name()))
		if readErr != nil {
			return usageError(stderr, "invalid receipt")
		}

		if v.Project == *project {
			records = append(records, v)
		}
	}

	sort.Slice(records, func(i, j int) bool {
		if records[i].when.Equal(records[j].when) {
			return records[i].ID < records[j].ID
		}

		return records[i].when.Before(records[j].when)
	})

	if writeStructured(stdout, "json", records) != nil {
		return 2
	}

	return 0
}

func (r *request) bindApproval(ctx context.Context, run *report.Run, gate *policy.Gate, now time.Time) (string, error) {
	old, err := r.trustedApproval(ctx)
	if err != nil {
		return "", err
	}

	next := repostate.Candidate(report.NewDocument(*run, gate.Evaluate(*run, now)))

	a := &run.Targets[0].Analysis
	if !old.Approved || old.Project != next.Project || a.Repository == nil {
		return "", errors.New("approved state for this project required")
	}

	if !old.Compatible(next) {
		delta := update.RepositoryChanges(old.Index, next.Index)
		return "", fmt.Errorf("repository contract changed, rescan and review a new candidate (file differences across selected inventories: %d)", len(delta.Files))
	}

	a.Repository.Previous = old.Digest
	a.Repository.Changes = update.RepositoryChanges(old.Index, next.Index)

	return old.Digest, nil
}
