// Package repostate binds a compact local review record to a static contract.
// A digest detects corruption. Only operator-controlled storage conveys trust.
package repostate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"

	"github.com/skarm/scout/internal/analysis/update"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/report"
)

const (
	Schema   = "scout.repository-state/v1"
	MaxBytes = 16 << 20
)

type Record struct {
	Schema   string                 `json:"schema"`
	Project  string                 `json:"project"`
	Scope    string                 `json:"scope"`
	Adapter  string                 `json:"adapter"`
	Engine   report.EngineIdentity  `json:"engine"`
	Plan     string                 `json:"plan"`
	Policy   string                 `json:"policy"`
	Snapshot string                 `json:"snapshot"`
	Index    update.RepositoryIndex `json:"index"`
	State    report.State           `json:"state"`
	Decision report.Decision        `json:"decision"`
	Reasons  []string               `json:"reasons"`
	Approved bool                   `json:"approved"`
	Digest   string                 `json:"digest"`
}

func hash(v any) string {
	data, _ := json.Marshal(v)
	sum := sha256.Sum256(data)

	return report.SHA256DigestPrefix + hex.EncodeToString(sum[:])
}

func (r Record) checksum() string {
	r.Digest = ""
	return hash(r)
}

func Candidate(d report.Document) Record {
	p := d.Run.Plan.Repository
	a := d.Run.Targets[0].Analysis
	r := Record{Schema: Schema, Project: p.Project, Scope: p.Scope, Adapter: p.Adapter, Engine: d.Run.Engine, Plan: hash(d.Run.Plan), Policy: d.Evaluation.PolicyDigest, Snapshot: a.Artifact.SnapshotSHA256, Index: update.IndexRepository(a), State: d.Run.State, Decision: d.Evaluation.Decision, Reasons: d.Evaluation.Reasons}
	r.Digest = r.checksum()

	return r
}

func (r Record) Compatible(next Record) bool {
	return r.Approved && r.Project == next.Project && r.Plan == next.Plan && r.Policy == next.Policy && r.Engine == next.Engine && r.Scope == next.Scope && r.Adapter == next.Adapter
}

func (r Record) approvable() bool {
	if r.State != report.RunComplete || r.Decision != report.Allow && r.Decision != report.Review || len(r.Reasons) == 0 {
		return false
	}

	for _, reason := range r.Reasons {
		if reason != "policy_allowed" && reason != "repository_first_review" && reason != "repository_indicator_exception" {
			return false
		}
	}

	return true
}

func (r Record) Approve(expected string, fresh Record) (Record, error) {
	// Records contain mutable slices. Recheck both snapshots at the point of approval.
	if r.Approved || !r.approvable() || expected != r.Digest || fresh.Digest != expected ||
		r.checksum() != expected || fresh.checksum() != expected {
		return Record{}, errors.New("candidate changed, incomplete, blocked or has independent review obligations")
	}

	r.Approved = true
	r.Digest = r.checksum()

	return r, nil
}

func Parse(data []byte) (Record, error) {
	var r Record
	if len(data) > MaxBytes || jsonconfig.ValidateSavedJSON(data) != nil {
		return r, errors.New("invalid repository state JSON")
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	if decoder.Decode(&r) != nil || r.Schema != Schema || r.Project == "" || len(r.Project) > report.MaxRepositoryProjectBytes || r.Adapter != report.RepositoryAdapter || r.Scope != report.RepositoryScopeFull && r.Scope != report.RepositoryScopeActivation || r.checksum() != r.Digest || r.Approved && !r.approvable() {
		return Record{}, errors.New("invalid repository state or digest")
	}

	if err := r.validateIndex(); err != nil {
		return Record{}, err
	}

	return r, nil
}

func (r Record) validateIndex() error {
	paths := map[string]bool{}
	for _, f := range r.Index.Files {
		if !fs.ValidPath(f.Path) || paths[f.Path] || (r.Approved || f.SHA256 != "") && !validHash(f.SHA256) || r.Approved && f.Status != report.CaptureCaptured {
			return errors.New("invalid repository file index")
		}

		paths[f.Path] = true
	}

	keys := map[string]bool{}
	for _, e := range r.Index.Declarations {
		if keys[e.Key] {
			return errors.New("duplicate declaration key")
		}

		keys[e.Key] = true
	}

	for _, e := range r.Index.Declarations {
		if !validContexts(e) {
			return errors.New("invalid script context")
		}

		for _, call := range e.Calls {
			if !keys[call] {
				return errors.New("invalid task dependency")
			}
		}

		if !paths[e.Path] || !validHash(e.Key) || !validHash(e.Fingerprint) {
			return errors.New("invalid declaration index")
		}

		for _, p := range e.Dependencies {
			if !paths[p] {
				return errors.New("invalid local dependency")
			}
		}
	}

	return nil
}

func validHash(s string) bool {
	if len(s) != sha256.Size*2 || strings.ToLower(s) != s {
		return false
	}

	_, err := hex.DecodeString(s)

	return err == nil
}

func validContexts(e update.Declaration) bool {
	if e.Context != "" && !validHash(e.Context) {
		return false
	}

	for _, id := range e.Invokes {
		if !validHash(id) {
			return false
		}
	}

	return true
}
