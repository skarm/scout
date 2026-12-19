// Package fetch captures explicitly requested remote bytes and pinned Git trees.
// It does not check out repositories, follow artifact links or start package tools.
package fetch

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/skarm/scout/internal/netpolicy"
	"github.com/skarm/scout/internal/textmatch"
	"github.com/skarm/scout/report"
)

const (
	codeChecksumMismatch               = "checksum_mismatch"
	codeChecksumNotSupportedForGITTree = "checksum_not_supported_for_git_tree"
	codeEmptyResponse                  = "empty_response"
	codeGithubRequiresFullCommitSha    = "github_requires_full_commit_sha"
	codeGithubRequiresRepositoryRoot   = "github_requires_repository_root"
	codeInvalidGithubURL               = "invalid_github_url"
	codeRedirectRefused                = "redirect_refused"
)

const (
	gitCommitHexBytes      = 40
	sha256HexBytes         = 2 * sha256.Size
	downloadUserAgent      = "scout-offline-first-mvp"
	maxRepositoryPartBytes = 128
	// MaxDownloadTimeout is the maximum supported download deadline.
	MaxDownloadTimeout     = 2 * time.Minute
	defaultDownloadBytes   = 32 << 20
	defaultDownloadTimeout = 30 * time.Second
	maxDownloadBytes       = 128 << 20
	maxDownloadURLBytes    = 4096
)

const (
	codeByteLimit                 = "byte_limit"
	codeBodyReadFailed            = "body_read_failed"
	codeInvalidRequest            = "invalid_request"
	codeNilContext                = "nil_context"
	codeNetworkPermissionRequired = "network_permission_required"
)

const (
	githubHost            = "github.com"
	gitCloneSuffix        = ".git"
	repositoryArchiveName = "repository.zip"
)

const defaultDownloadName = "download.bin"

// Options configures explicitly permitted remote acquisition. Defaults keep
// network access disabled.
type Options struct {
	// Enabled permits remote requests. DefaultOptions leaves it false.
	Enabled bool
	// AllowLoopback permits loopback destinations and plain HTTP to numeric
	// loopback addresses.
	AllowLoopback bool
	// Git selects Smart HTTP for a clone URL with no explicit revision.
	Git bool
	// GitAuth is scoped to its validated HTTPS origin and used only for Git.
	GitAuth        *GitCredentials `json:"-"`
	Revision       string          // Optional full Git commit SHA. Smart HTTP otherwise captures HEAD.
	ExpectedSHA256 string          // Optional checksum of the downloaded bytes, not the snapshot.
	// MaxBytes limits received bytes and the captured payload.
	MaxBytes int64
	// Timeout limits acquisition of one target, including any Git processing.
	Timeout time.Duration
	RootCAs *x509.CertPool // Explicit trust from the API caller; never from an artifact.
}

// Provenance is the report representation of remote acquisition metadata.
type Provenance = report.SourceProvenance

// Payload contains downloaded bytes and the acquisition metadata associated
// with them.
type Payload struct {
	// BodyBytes counts HTTP download bytes read, including partial reads on failure.
	BodyBytes int64
	// Name is the safe capture label assigned to Data.
	Name string
	// Data contains the complete captured bytes after size and checksum
	// validation.
	Data []byte
	// Source records acquisition identity and checksum verification for Data.
	Source Provenance
}
type (
	// Target describes one resolved download request. Resolving it does not access
	// the network.
	Target struct {
		// URL is the resolved download address, including a pinned codeload URL for
		// GitHub inputs.
		URL string
		// Name is the safe capture filename assigned to the response.
		Name string
		// Kind identifies a direct download, GitHub archive or pinned Git tree.
		Kind string
		// Revision is the selected commit SHA, or empty when Git must capture HEAD.
		Revision string
	}
	// Error contains a stable acquisition failure code without the raw target URL.
	Error struct {
		// Code is a stable machine-readable condition identifier.
		Code string
	}
)

// DefaultOptions returns bounded download settings with network permission
// disabled.
func DefaultOptions() Options {
	return Options{MaxBytes: defaultDownloadBytes, Timeout: defaultDownloadTimeout}
}

// IsRemote reports whether s contains a URL scheme separator. It does not
// validate the URL or authorize network access.
func IsRemote(s string) bool { return strings.Contains(s, "://") }

// ResolveTarget is pure. Unauthenticated GitHub pins use codeload. Git mode or
// a revision on another host selects Smart HTTP.
func ResolveTarget(raw string, o Options) (Target, error) {
	if err := o.Validate(); err != nil {
		return Target{}, err
	}

	if !o.Enabled {
		return Target{}, fail(codeNetworkPermissionRequired)
	}

	u, err := parseURL(raw, o.AllowLoopback)
	if err != nil {
		return Target{}, err
	}

	t := Target{URL: u.String(), Name: defaultDownloadName, Kind: "https"}
	if strings.EqualFold(u.Hostname(), githubHost) {
		if !o.Git && (o.Revision == "" || !o.GitAuth.applies(u)) {
			return githubTarget(u, o.Revision)
		}

		owner, repo, err := githubRepository(u)
		if err != nil {
			return Target{}, err
		}

		t.URL = "https://" + githubHost + "/" + owner + "/" + repo + gitCloneSuffix
	}

	if o.Git || o.Revision != "" {
		if o.ExpectedSHA256 != "" {
			return Target{}, fail(codeChecksumNotSupportedForGITTree)
		}

		return Target{URL: t.URL, Name: repositoryArchiveName, Kind: KindGitTree, Revision: strings.ToLower(o.Revision)}, nil
	}

	name := path.Base(u.Path)
	if safeName(name) {
		t.Name = name
	}

	return t, nil
}

// PermittedIP reports whether an address passes the download network policy.
// Loopback addresses require loopback to be true.
func PermittedIP(a netip.Addr, loopback bool) bool { return netpolicy.PermittedIP(a, loopback) }

// Get downloads an explicitly permitted target under ctx and validates its
// byte limit and optional checksum. Redirects are rejected.
func Get(ctx context.Context, raw string, o Options) (Payload, error) {
	var out Payload
	if ctx == nil {
		return out, fail(codeNilContext)
	}

	if err := ctx.Err(); err != nil {
		return out, err
	}

	target, err := ResolveTarget(raw, o)
	if err != nil {
		return out, err
	}

	out.Name = target.Name

	out.Source = Provenance{
		Kind:              target.Kind,
		TargetSHA256:      hash([]byte(raw)),
		DownloadURLSHA256: hash([]byte(target.URL)),
		Revision:          target.Revision,
		Status:            report.OutcomeFailed,
	}
	if target.Kind == KindGitTree {
		data, revision, err := fetchGitTree(ctx, target, o, &out.BodyBytes)

		out.Source.Revision = revision
		if err != nil {
			return out, err
		}

		return out.capture(data, o)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL, nil)
	if err != nil {
		return out, fail(codeInvalidRequest)
	}

	req.Header.Set(netpolicy.HeaderUserAgent, downloadUserAgent)
	req.Header.Set(netpolicy.HeaderAcceptEncoding, netpolicy.IdentityEncoding)

	data, err := readDownload(ctx, req, o, &out.BodyBytes)
	if err != nil {
		return out, err
	}

	if err := ctx.Err(); err != nil {
		return out, err
	}

	return out.capture(data, o)
}

// Validate checks download budgets, pin syntax and options that require
// network permission without making a request.
func (o Options) Validate() error {
	for _, budget := range []struct {
		value int64
		min   int64
		max   int64
		code  string
	}{
		{value: o.MaxBytes, min: 1, max: maxDownloadBytes, code: "invalid_byte_budget"},
		{value: int64(o.Timeout), min: 1, max: int64(MaxDownloadTimeout), code: "invalid_timeout"},
	} {
		if budget.value < budget.min || budget.value > budget.max {
			return fail(budget.code)
		}
	}

	if err := ValidatePins(o.Revision, o.ExpectedSHA256); err != nil {
		return err
	}

	if !o.Enabled && o.requiresNetwork() {
		return fail(codeNetworkPermissionRequired)
	}

	return nil
}

// ValidatePins checks remote pin syntax independently of network permissions.
func ValidatePins(revision, checksum string) error {
	for _, pin := range []struct {
		value  string
		length int
		code   string
	}{
		{value: revision, length: gitCommitHexBytes, code: "revision_must_be_full_commit_sha"},
		{value: checksum, length: sha256HexBytes, code: "invalid_expected_checksum"},
	} {
		if pin.value != "" && !isHex(pin.value, pin.length) {
			return fail(pin.code)
		}
	}

	return nil
}

func (o Options) requiresNetwork() bool {
	return o.AllowLoopback || o.Git || o.GitAuth != nil || o.Revision != "" || o.ExpectedSHA256 != "" || o.RootCAs != nil
}

// Error returns a stable remote-input failure code without raw URL or network
// error text.
func (e *Error) Error() string { return "remote input: " + e.Code }

func (out Payload) capture(data []byte, o Options) (Payload, error) {
	if len(data) == 0 {
		return out, fail(codeEmptyResponse)
	}

	digest := hash(data)
	if o.ExpectedSHA256 != "" && subtle.ConstantTimeCompare([]byte(digest), []byte(strings.ToLower(o.ExpectedSHA256))) != 1 {
		return out, fail(codeChecksumMismatch)
	}

	out.Data = data
	out.Source.BytesSHA256, out.Source.Bytes, out.Source.Status = digest, int64(len(data)), report.CaptureCaptured
	out.Source.ExpectedChecksumVerified = o.ExpectedSHA256 != ""

	return out, nil
}

func newClient(o Options) (*http.Client, *http.Transport) {
	transport := netpolicy.Transport(o.Timeout, o.AllowLoopback, o.RootCAs)
	client := &http.Client{
		Transport:     transport,
		Timeout:       o.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return fail(codeRedirectRefused) },
	}

	return client, transport
}

func fail(code string) error { return &Error{Code: code} }

func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}

	_, err := hex.DecodeString(s)

	return err == nil
}

func hash(s []byte) string {
	h := sha256.Sum256(s)
	return hex.EncodeToString(h[:])
}

func repoPart(s string) bool {
	return s != "." && s != ".." && textmatch.Token(s, maxRepositoryPartBytes, "_.-")
}

func safeName(s string) bool { return repoPart(s) && !strings.HasPrefix(s, ".") }

func parseURL(raw string, loopback bool) (*url.URL, error) {
	u, err := netpolicy.ParseURL(raw, netpolicy.URLPolicy{MaxBytes: maxDownloadURLBytes, AllowLoopback: loopback})
	if e, ok := errors.AsType[*netpolicy.Error](err); ok {
		return nil, fail(e.Code)
	}

	return u, err
}

func githubTarget(u *url.URL, revision string) (Target, error) {
	t := Target{}

	owner, repo, err := githubRepository(u)
	if err != nil {
		return t, err
	}

	if revision == "" {
		return t, fail(codeGithubRequiresFullCommitSha)
	}

	t.Kind, t.Revision, t.Name = "github-archive", strings.ToLower(revision), repositoryArchiveName
	t.URL = "https://codeload.github.com/" + owner + "/" + repo + "/zip/" + t.Revision

	return t, nil
}

func githubRepository(u *url.URL) (string, string, error) {
	if u.Port() != "" && u.Port() != "443" {
		return "", "", fail(codeInvalidGithubURL)
	}

	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 2 {
		return "", "", fail(codeGithubRequiresRepositoryRoot)
	}

	parts[1] = strings.TrimSuffix(parts[1], gitCloneSuffix)
	for _, p := range parts {
		if !repoPart(p) {
			return "", "", fail(codeInvalidGithubURL)
		}
	}

	return parts[0], parts[1], nil
}
