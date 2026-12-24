package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/skarm/scout/baseline"
	"github.com/skarm/scout/report"
)

// gateDigestV1 hashes the original gate-v1 JSON byte sequence. Field order
// and omission rules are part of the approval format.
func gateDigestV1(o *Options) (string, error) {
	// Borrow required strings from the immutable gate. Optional strings stay
	// values so omitempty checks their contents.
	type wireOptions struct {
		ID                     *string            `json:"id"`
		FailAt                 *report.Severity   `json:"fail_at"`
		Approvals              *baseline.Document `json:"approvals,omitempty"`
		ApprovedSnapshotSHA256 string             `json:"approved_snapshot_sha256,omitempty"`
		AllowGlobs             bool               `json:"allow_globs"`
		ReviewBelowThreshold   bool               `json:"review_below_threshold"`
		Scope                  *ScopePolicy       `json:"scope"`
		RepositoryPack         string             `json:"repository_pack,omitempty"`
		BlockRepositoryMatches bool               `json:"block_repository_matches,omitempty"`
		ActivationChangesOnly  bool               `json:"activation_changes_only,omitempty"`
	}

	encoded, err := json.Marshal(struct {
		Version string      `json:"version"`
		Options wireOptions `json:"options"`
	}{
		Version: "gate-v1",
		Options: wireOptions{
			ID:                     &o.ID,
			FailAt:                 &o.FailAt,
			Approvals:              o.Approvals,
			ApprovedSnapshotSHA256: o.ApprovedSnapshotSHA256,
			AllowGlobs:             o.AllowGlobs,
			ReviewBelowThreshold:   o.ReviewBelowThreshold,
			Scope:                  &o.Scope,
			RepositoryPack:         o.RepositoryPack,
			BlockRepositoryMatches: o.BlockRepositoryMatches,
			ActivationChangesOnly:  o.ActivationChangesOnly,
		},
	})
	if err != nil {
		return "", errors.New("policy cannot be encoded")
	}

	digest := sha256.Sum256(encoded)

	return report.SHA256DigestPrefix + hex.EncodeToString(digest[:]), nil
}
