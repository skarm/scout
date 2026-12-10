package envcompare_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/skarm/scout"
	"github.com/skarm/scout/internal/capture/envsnapshot"
	"github.com/skarm/scout/internal/envcompare"
	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"
)

func TestCheckpointRoundTripBindsInspection(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	path := filepath.Join(root, "notes.txt")

	if err := os.WriteFile(path, []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}

	paths := map[string]string{"root": root}
	snapshot, err := envsnapshot.Capture(t.Context(), paths)
	if err != nil {
		t.Fatal(err)
	}

	options := scout.DefaultOptions()
	options.Profile = scout.Custom
	options.Checks = &scout.Checks{}

	scanner, err := scout.New(t.Context(), options)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = scanner.Close() })

	run, err := scanner.ScanEnvironment(t.Context(), envcompare.NamedTargets(paths))
	if err != nil {
		t.Fatal(err)
	}

	gate, err := policy.New(policy.Options{FailAt: report.High, Scope: policy.SelectedScope})
	if err != nil {
		t.Fatal(err)
	}

	checkpoint := envcompare.Checkpoint{
		Snapshot:   snapshot,
		Inspection: report.NewDocument(run, gate.Evaluate(run, time.Now().UTC())),
		Discovery:  &envcompare.CheckpointDiscovery{Arguments: []string{"roots"}},
	}
	data, err := envcompare.EncodeCheckpoint(checkpoint)
	if err != nil {
		t.Fatal(err)
	}

	decoded, err := envcompare.DecodeCheckpoint(data)
	if err != nil {
		t.Fatal(err)
	}

	if decoded.Snapshot.Digest != checkpoint.Snapshot.Digest ||
		decoded.Inspection.Run.Digest != checkpoint.Inspection.Run.Digest ||
		!reflect.DeepEqual(decoded.Discovery, checkpoint.Discovery) {
		t.Fatal("checkpoint round trip changed its contents")
	}

	if err := os.WriteFile(path, []byte("after"), 0o600); err != nil {
		t.Fatal(err)
	}

	checkpoint.Snapshot, err = envsnapshot.Capture(t.Context(), paths)
	if err != nil {
		t.Fatal(err)
	}

	data, err = envcompare.EncodeCheckpoint(checkpoint)
	if err == nil || !strings.Contains(err.Error(), "generated snapshot cannot be reopened: saved") || data != nil {
		t.Fatalf("mismatched inspection produced checkpoint bytes: %d bytes, %v", len(data), err)
	}
}
