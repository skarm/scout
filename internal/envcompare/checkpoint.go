package envcompare

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/skarm/scout/internal/capture/envsnapshot"
	"github.com/skarm/scout/internal/discovery"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/report"
)

// MaxCheckpointBytes bounds a serialized checkpoint including its inspection.
const MaxCheckpointBytes = 48 << 20

// Checkpoint is the saved environment, the inspection of its captured bytes,
// and optional discovery metadata.
type Checkpoint struct {
	Snapshot   envsnapshot.Snapshot `json:"snapshot"`
	Inspection report.Document      `json:"inspection"`
	Discovery  *CheckpointDiscovery `json:"discovery,omitempty"`
}

// CheckpointDiscovery archives the operator's discovery selection. Arguments
// hold discovery flags. The command adapter rebuilds publication protection
// when discovery is replayed.
type CheckpointDiscovery struct {
	Arguments    []string                `json:"arguments"`
	Inventory    discovery.Snapshot      `json:"inventory"`
	RootBindings []discovery.RootBinding `json:"root_bindings,omitempty"`
}

// DecodeCheckpoint validates both seals and binds the inspection to the
// captured roots. Callers bound the size of the source before reading it.
func DecodeCheckpoint(data []byte) (Checkpoint, error) {
	if err := jsonconfig.ValidateSavedJSON(data); err != nil {
		return Checkpoint{}, err
	}

	var checkpoint Checkpoint

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&checkpoint); err != nil {
		return Checkpoint{}, errors.New("invalid environment snapshot JSON")
	}

	if err := checkpoint.Snapshot.Validate(); err != nil {
		return Checkpoint{}, err
	}

	if len(checkpoint.Snapshot.Roots) == 0 {
		return Checkpoint{}, errors.New("saved environment must contain at least one root")
	}

	if err := checkpoint.Inspection.Validate(); err != nil {
		return Checkpoint{}, errors.New("invalid saved inspection report")
	}

	if err := CheckInspection(checkpoint.Snapshot, checkpoint.Inspection); err != nil {
		return Checkpoint{}, fmt.Errorf("saved %w", err)
	}

	return checkpoint, nil
}

// EncodeCheckpoint produces a bounded checkpoint that can be reopened by
// DecodeCheckpoint. Publication and filesystem permissions belong to callers.
func EncodeCheckpoint(checkpoint Checkpoint) ([]byte, error) {
	data, err := json.Marshal(checkpoint)
	if err != nil {
		return nil, fmt.Errorf("cannot encode environment snapshot: %w", err)
	}

	if len(data) > MaxCheckpointBytes {
		return nil, fmt.Errorf("snapshot output is %d bytes, exceeding the %d-byte limit", len(data), MaxCheckpointBytes)
	}

	if _, err := DecodeCheckpoint(data); err != nil {
		return nil, fmt.Errorf("generated snapshot cannot be reopened: %w", err)
	}

	return data, nil
}
