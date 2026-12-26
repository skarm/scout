// Package external follows explicitly authorized literal source references.
// It only captures bytes: no Git, package manager, shell or target code runs.
package external

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/skarm/scout/fetch"
	"github.com/skarm/scout/internal/artifactpath"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/netpolicy"
	"github.com/skarm/scout/internal/syntax/filetype"
	"github.com/skarm/scout/report"
)

const (
	externalDirectory       = ".scout-external"
	statusLimit             = "limit"
	statusDenied            = "denied"
	statusNamespaceConflict = "namespace_conflict"
	statusArchiveSizeLimit  = "archive_size_limit"
)

const (
	maxExternalDepth    = 8
	maxExternalRequests = 64
	maxExternalBytes    = 32 << 20
	// MaxOrigins bounds the number of allowed external origins.
	MaxOrigins            = 32
	maxExternalURLBytes   = 2048
	maxFileReferences     = 512
	maxReferenceInventory = 4096
)

var referencePattern = regexp.MustCompile(`https?://[^\s<>"'` + "`" + `\\]+`)

type Options struct {
	AllowedOrigins        []string
	MaxDepth, MaxRequests int
	MaxBytes              int64
}

type queued struct {
	file  artifact.File
	depth int
}

type traversal struct {
	ctx                   context.Context
	options               Options
	download              fetch.Options
	limits                report.CaptureLimits
	report                *report.ExternalClosure
	files                 []artifact.File
	skipped               []report.File
	diagnostics           []report.Diagnostic
	queue                 []queued
	names                 artifactpath.Namespace
	namespaceConflict     bool
	allowed               map[string]bool
	seen                  map[string]string
	rootBytes, downloaded int64
	requests, entries     int
}

func (o Options) Validate(loopback bool) error {
	if o.MaxDepth < 1 || o.MaxDepth > maxExternalDepth ||
		o.MaxRequests < 1 || o.MaxRequests > maxExternalRequests ||
		o.MaxBytes < 1 || o.MaxBytes > maxExternalBytes ||
		len(o.AllowedOrigins) < 1 || len(o.AllowedOrigins) > MaxOrigins {
		return errors.New("invalid external traversal limits")
	}

	for _, origin := range o.AllowedOrigins {
		u, err := netpolicy.ParseURL(origin, netpolicy.URLPolicy{MaxBytes: maxExternalURLBytes, AllowLoopback: loopback})
		if err != nil || u.Path != "" && u.Path != "/" {
			return errors.New("external origins must be explicit HTTPS origins")
		}
	}

	return nil
}

func Expand(ctx context.Context, snapshot artifact.Snapshot, o Options, download fetch.Options, limits report.CaptureLimits) (artifact.Snapshot, *report.ExternalClosure, error) {
	closure := &report.ExternalClosure{
		MaxDepth:    o.MaxDepth,
		MaxRequests: o.MaxRequests,
		MaxBytes:    o.MaxBytes,
		References:  []report.ExternalReference{},
	}
	if !download.Enabled {
		return snapshot, closure, errors.New("external download permission required")
	}

	if err := o.Validate(download.AllowLoopback); err != nil {
		return snapshot, closure, err
	}

	closure.Complete = true

	t := newTraversal(ctx, snapshot, o, download, limits, closure)
	for i := 0; i < len(t.queue); i++ {
		if ctx.Err() != nil {
			closure.Complete = false
			break
		}

		t.inspect(t.queue[i])
	}

	if !closure.Complete {
		t.diagnostics = append(t.diagnostics, report.Diagnostic{
			Code:         "external_closure_incomplete",
			Message:      "At least one external source was denied, failed or exceeded a traversal budget.",
			AffectsScope: true,
		})
	}

	// Published files can populate previously empty directories. Failed or
	// denied references leave the original directory inventory unchanged.
	empty := snapshot.EmptyDirectories()
	if len(empty) > 0 && len(t.seen) > 0 {
		populated := map[string]bool{externalDirectory: true}
		for _, name := range t.seen {
			populated[path.Dir(name)] = true
		}

		empty = slices.DeleteFunc(empty, func(dir string) bool { return populated[dir] })
	}

	result := artifact.New(snapshot.Metadata().SourceKind+"+external", t.files, t.skipped, t.diagnostics, snapshot.Complete() && closure.Complete).
		WithEntriesVisited(t.entries).WithEmptyDirectories(empty)

	return result, closure, ctx.Err()
}

func newTraversal(ctx context.Context, snapshot artifact.Snapshot, o Options, download fetch.Options, limits report.CaptureLimits, closure *report.ExternalClosure) *traversal {
	t := &traversal{
		ctx:         ctx,
		options:     o,
		download:    download,
		limits:      limits,
		report:      closure,
		files:       snapshot.Files(),
		entries:     snapshot.EntriesVisited(),
		diagnostics: snapshot.Diagnostics(),
		allowed:     map[string]bool{},
		seen:        map[string]string{},
	}
	for _, f := range snapshot.Metadata().Files {
		t.reserve(f.Path, false)

		if f.Status != report.CaptureCaptured {
			t.skipped = append(t.skipped, f)
		} else {
			t.rootBytes += f.Size
		}
	}

	for _, directory := range snapshot.EmptyDirectories() {
		t.reserve(directory, true)
	}

	for _, file := range t.files {
		t.queue = append(t.queue, queued{file: file, depth: 0})
	}

	for _, raw := range o.AllowedOrigins {
		u, _ := url.Parse(raw)
		t.allowed[strings.ToLower(u.Scheme+"://"+u.Host)] = true
	}

	return t
}

// Only paths under the generated directory can collide with downloaded files.
func (t *traversal) reserve(name string, directory bool) {
	first, _, _ := strings.Cut(name, "/")
	if !strings.EqualFold(first, externalDirectory) || t.namespaceConflict {
		return
	}

	t.namespaceConflict = artifactpath.Validate(name, t.limits.MaxPathBytes, t.limits.MaxDepth) != nil ||
		t.names.Add(name, directory) != nil
}

func (t *traversal) inspect(item queued) {
	text := item.file.Content()

	matches := referencePattern.FindAllStringIndex(text, maxFileReferences+1)
	if len(matches) > maxFileReferences {
		t.report.Complete = false
		matches = matches[:maxFileReferences]
	}

	for _, at := range matches {
		if len(t.report.References) >= maxReferenceInventory {
			t.report.Complete = false
			break
		}

		raw := strings.TrimRight(text[at[0]:at[1]], ".,;:)]}")
		if len(raw) > maxExternalURLBytes {
			t.report.Complete = false
			continue
		}

		u, err := url.Parse(raw)
		if err != nil || !externalSource(u.Path) {
			continue
		}

		meta := item.file.Metadata()
		ref := report.ExternalReference{
			Source: report.SourceRef{
				Path:       meta.Path,
				SHA256:     meta.SHA256,
				ByteStart:  at[0],
				ByteEnd:    at[0] + len(raw),
				SpanSHA256: artifact.Hash([]byte(raw)),
			},
			URLSHA256: artifact.Hash([]byte(raw)),
			Depth:     item.depth + 1,
			Status:    statusDenied,
		}
		t.follow(raw, u, item.depth, &ref)

		if ref.Status != report.CaptureCaptured && ref.Status != report.CaptureAlreadyCaptured {
			t.report.Complete = false
		}

		t.report.References = append(t.report.References, ref)
	}
}

func (t *traversal) follow(raw string, u *url.URL, depth int, ref *report.ExternalReference) {
	if existing, ok := t.seen[raw]; ok {
		ref.Path = existing
		ref.Status = report.CaptureAlreadyCaptured

		return
	}

	if !t.allowed[strings.ToLower(u.Scheme+"://"+u.Host)] {
		return
	}

	if depth >= t.options.MaxDepth || t.requests >= t.options.MaxRequests || len(t.files) >= t.limits.MaxFiles || t.entries >= t.limits.MaxEntries {
		ref.Status = statusLimit
		return
	}

	options := t.download
	options.Git, options.GitAuth = false, nil
	options.Revision = ""
	options.ExpectedSHA256 = ""

	options.MaxBytes = min(options.MaxBytes, t.limits.MaxFileBytes, t.limits.MaxTotalBytes-t.rootBytes-t.downloaded, t.options.MaxBytes-t.downloaded)
	if options.MaxBytes < 1 {
		ref.Status = statusLimit
		return
	}

	t.requests++

	payload, err := fetch.Get(t.ctx, raw, options)
	t.downloaded += payload.BodyBytes

	if err != nil {
		ref.Status = report.OutcomeFailed
		return
	}

	if int64(len(payload.Data)) > t.limits.MaxArchiveBytes && filetype.Inspect(payload.Name, string(payload.Data), false).Category == "archive" {
		ref.Status = statusArchiveSizeLimit
		return
	}

	t.publish(raw, payload, ref)
}

func (t *traversal) publish(raw string, payload fetch.Payload, ref *report.ExternalReference) {
	name := fmt.Sprintf("%s/%s/%s", externalDirectory, ref.URLSHA256, payload.Name)
	if len(name) > t.limits.MaxPathBytes || strings.Count(name, "/")+1 > t.limits.MaxDepth {
		ref.Status = statusLimit
		return
	}

	if t.namespaceConflict || artifactpath.Validate(name, t.limits.MaxPathBytes, t.limits.MaxDepth) != nil || t.names.Add(name, false) != nil {
		ref.Status = statusNamespaceConflict
		return
	}

	file := artifact.NewFile(name, payload.Data, false).WithGeneratedName()
	t.files = append(t.files, file)
	t.entries++
	t.queue = append(t.queue, queued{file: file, depth: ref.Depth})
	t.seen[raw] = name
	ref.Path = name
	ref.BytesSHA256 = file.Metadata().SHA256
	ref.Status = report.CaptureCaptured
}

func externalSource(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".md", ".txt", ".py", ".sh", ".bash", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx", ".go", ".sql", ".json", ".yaml", ".yml", ".toml", ".zip", ".tar", ".gz":
		return true
	}

	return false
}
