// Command repo-open runs one trusted Scout process for each selected folder.
// Build and run this example from an operator-owned directory.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/skarm/scout/internal/capture/rootfs"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"
)

const (
	scanner = "/opt/trusted/bin/scout"
	editor  = "/opt/trusted/bin/code"
	// Set these together in an operator-owned build for organization policy.
	packFile      = ""
	packKey       = ""
	packPublisher = ""
	packVersion   = "1"
	packDigest    = ""
	projectID     = ""
	blockMatches  = false
	reviewBelow   = false
	stateFile     = ""
	stateDigest   = ""
)

func folderInfo(name string) (os.FileInfo, error) {
	dir, err := rootfs.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()

	f, err := dir.Open(".")
	if err != nil {
		return nil, err
	}

	defer func() { _ = f.Close() }()

	return f.Stat()
}

func main() {
	if len(os.Args) < 2 {
		_, _ = fmt.Fprintln(os.Stderr, "repo-open FOLDER [FOLDER...]")

		os.Exit(2)
	}

	code := 0

	for _, folder := range os.Args[1:] {
		status := openFolder(context.Background(), folder, os.Stderr)
		if status == 2 {
			_, _ = fmt.Fprintf(os.Stderr, "Check incomplete or opening failed for %q. No admission.\n", folder)
		}

		code = max(code, status)
	}

	os.Exit(code)
}

// The operator can tune this allocation budget in a trusted build. It
// applies to retained JSON, independently of pretty printing on stdout.
const (
	reportBudget     = 256 << 20
	scanTimeout      = 125 * time.Second
	processWaitDelay = 2 * time.Second
)

type reportStream struct {
	data                   bytes.Buffer
	quoted, escaped, space bool
	failed                 bool
}

// Collapse runs of insignificant JSON whitespace while receiving stdout.
// Keep one separator so malformed tokens cannot become valid by concatenation.
// State crosses pipe reads, including a split escape inside a quoted value.
func (b *reportStream) Write(p []byte) (int, error) {
	for i, c := range p {
		if b.quoted {
			switch {
			case b.escaped:
				b.escaped = false
			case c == '\\':
				b.escaped = true
			case c == '"':
				b.quoted = false
			}
		} else {
			space := c == ' ' || c == '\n' || c == '\r' || c == '\t'
			if space && b.space {
				continue
			}

			b.space = space
			b.quoted = c == '"'
		}

		if b.data.Len() >= reportBudget {
			b.failed = true
			return i, io.ErrShortBuffer
		}

		_ = b.data.WriteByte(c)
	}

	return len(p), nil
}

// Check the selected directory without following a final link. Pass the
// physical path to both processes so neither can clean away a link/.. pair.
func selectedFolder(folder string) (string, os.FileInfo, error) {
	name, err := rootfs.AbsoluteTarget(folder)
	if err != nil {
		return "", nil, err
	}

	before, err := folderInfo(name)
	if err != nil {
		return "", nil, err
	}

	root, err := filepath.EvalSymlinks(name)
	if err != nil {
		return "", nil, err
	}

	return root, before, nil
}

func openFolder(ctx context.Context, folder string, w io.Writer) int {
	root, before, err := selectedFolder(folder)
	if err != nil || !before.IsDir() {
		return 2
	}

	ctx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()

	var out reportStream

	cmd := exec.CommandContext(ctx, scanner, "scan", "-R", "--files", "all", "--coverage", "conservative", "--format", "json")

	if packDigest != "" || packFile != "" || packKey != "" || packPublisher != "" {
		if !filepath.IsAbs(packFile) || !filepath.IsAbs(packKey) || len(packDigest) != sha256.Size*2 || packPublisher == "" {
			return 2
		}

		cmd.Args = append(cmd.Args, "--pack", packFile, "--pack-key", packKey, "--pack-publisher", packPublisher, "--pack-version", packVersion, "--pack-sha256", packDigest)
	}

	if projectID != "" {
		cmd.Args = append(cmd.Args, "--project-id", projectID)
	}

	if stateFile != "" || stateDigest != "" {
		if !filepath.IsAbs(stateFile) || projectID == "" || stateDigest == "" {
			return 2
		}

		cmd.Args = append(cmd.Args, "--state", stateFile)
	}

	cmd.Args = append(cmd.Args, "--", root)
	cmd.Dir = filepath.Dir(scanner)
	cmd.Stdout = &out
	cmd.WaitDelay = processWaitDelay

	err = cmd.Run()

	if out.failed {
		_, _ = fmt.Fprintf(w, "Report exceeded the operator budget of %d bytes.\n", reportBudget)
		return 2
	}

	if cmd.ProcessState == nil || ctx.Err() != nil || err != nil && cmd.ProcessState.Success() {
		return 2
	}

	code := checkResult(out.data.Bytes(), cmd.ProcessState.ExitCode(), root, w)
	if code != 0 {
		_, _ = fmt.Fprintf(w, "Folder remains closed (Scout status %d).\n", code)
		return code
	}

	after, err := folderInfo(root)
	if ctx.Err() != nil || err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		return 2
	}

	launch := exec.CommandContext(context.WithoutCancel(ctx), editor, "--")
	launch.Args = append(launch.Args, root)

	launch.Dir = filepath.Dir(editor)
	if launch.Start() != nil {
		return 2
	}

	if launch.Process.Release() != nil {
		return 2
	}

	return 0
}

func checkResult(data []byte, exit int, root string, w io.Writer) int {
	var d report.Document

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	if !utf8.Valid(data) || jsonconfig.ValidateRepositoryReportJSON(data) != nil || dec.Decode(&d) != nil || d.Validate() != nil || d.Schema != report.DocumentSchema || d.Operation != report.ScanOperation || len(d.Run.Targets) != 1 {
		return 2
	}

	t := d.Run.Targets[0]

	p := d.Run.Plan
	if t.Label != root || p.Repository == nil || p.Repository.Scope != report.RepositoryScopeFull || p.Name != "standard" || p.Egress.Enabled() || t.Analysis.Repository == nil || t.Analysis.Repository.Previous != stateDigest {
		return 2
	}

	if p.Repository.Pack != packDigest || p.Repository.Project != projectID || p.Repository.Publisher != packPublisher || packDigest != "" && strconv.Itoa(p.Repository.PackVersion) != packVersion {
		return 2
	}

	gate, err := policy.New(policy.Options{Scope: policy.ConservativeScope, FailAt: report.High, RepositoryPack: packDigest, BlockRepositoryMatches: blockMatches, ReviewBelowThreshold: reviewBelow})
	if err != nil || gate.Digest() != d.Evaluation.PolicyDigest || policy.Code(d) != exit || len(d.Evaluation.Suppressed) != 0 {
		return 2
	}

	fresh := gate.WithRepositoryApproval(stateDigest).Evaluate(d.Run, time.Now())
	if fresh.Decision != d.Evaluation.Decision || !slices.Equal(fresh.Reasons, d.Evaluation.Reasons) {
		return 2
	}

	if err = showResult(w, root, d); err != nil {
		return 2
	}

	return exit
}

func showResult(w io.Writer, root string, d report.Document) error {
	t := d.Run.Targets[0]
	if _, err := fmt.Fprintf(w, "Last check %s %q full %s %s %q\n", time.Now().UTC().Format(time.RFC3339), root, d.Run.Digest, d.Evaluation.Decision, d.Evaluation.Reasons); err != nil {
		return err
	}

	paths := map[string]string{}
	for _, node := range t.Analysis.Components.Components {
		paths[node.ID] = node.Path
	}

	for _, edge := range t.Analysis.Components.Edges {
		if edge.Source != nil {
			if _, err := fmt.Fprintf(w, "  %q byte %d → %q (%s)\n", edge.Source.Path, edge.Source.ByteStart, paths[edge.To], edge.Relation); err != nil {
				return err
			}
		}
	}

	for _, e := range t.Analysis.Repository.Entries {
		if e.Gap != "" {
			if _, err := fmt.Fprintf(w, "  %q %q incomplete (%q)\n", paths[e.ID], e.Event, e.Gap); err != nil {
				return err
			}
		}
	}

	return nil
}
