// Package osv performs bounded, opt-in OSV queries for exact captured
// coordinates. It never installs packages or treats a range as a selected version.
package osv

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/skarm/scout/fetch"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/textmatch"
	"github.com/skarm/scout/report"
)

const (
	statusInvalidResponse        = "invalid_response"
	statusNotCached              = "not_cached"
	statusPaginationLoop         = "pagination_loop"
	statusPending                = "pending"
	statusProviderFailed         = "provider_failed"
	statusQueryLimit             = "query_limit"
	statusRequestLimit           = "request_limit"
	statusResultLimit            = "result_limit"
	statusSnapshotIncomplete     = "snapshot_incomplete"
	statusSnapshotUnavailable    = "snapshot_unavailable"
	statusSnapshotUnknownVersion = "snapshot_unknown_version"
	statusUnresolvedVersion      = "unresolved_version"
)

const (
	fieldResults         = "results"
	fieldError           = "error"
	fieldVulns           = "vulns"
	fieldNextPageToken   = "next_page_token"
	fieldID              = "id"
	fieldModified        = "modified"
	fieldVersion         = "version"
	fieldQueriedAt       = "queried_at"
	fieldRecords         = "records"
	fieldEcosystem       = "ecosystem"
	fieldName            = "name"
	fieldVulnerabilities = "vulnerabilities"
	fieldKind            = "kind"
	fieldSource          = "source"
	fieldURL             = "url"
	fieldRevision        = "revision"
	fieldDetail          = "detail"
	fieldSummary         = "summary"
	fieldAdvisoryAliases = "aliases"
	fieldSeverity        = "severity"
)

const (
	maxOSVTimeout        = 2 * time.Minute
	minCacheAge          = time.Minute
	maxCacheAge          = 365 * 24 * time.Hour
	maxAdvisoryIDBytes   = 160
	maxModifiedTimeBytes = 128
	maxResponse          = 256 << 10
	maxCoordinateResults = 4096
	maxPageResults       = 1024
	maxCacheRecords      = 4096
	maxQueries           = 8192
	maxRequests          = 256
	defaultTimeout       = 20 * time.Second
	defaultMaxQueries    = 4096
	defaultMaxRequests   = 128
	defaultCacheAge      = 7 * 24 * time.Hour
	queryBatchSize       = 64
	maxPageTokenBytes    = 4096
)

// Options configures explicit offline-cache or network advisory lookup.
// Defaults keep lookup disabled.
type Options struct {
	// RootCAs supplies an optional caller-trusted CA pool for advisory requests.
	RootCAs *x509.CertPool
	// Endpoint is the explicit operator-selected service URL. It is never read
	// from inspected content.
	Endpoint string
	// Offline is an explicitly supplied, exact-query cache, not a complete CVE DB.
	Offline []byte
	// Snapshot selects operator-supplied OSV ecosystem archives without network access.
	Snapshot *Snapshot
	// Timeout bounds a network advisory request.
	Timeout time.Duration
	// MaxQueries bounds distinct exact-coordinate advisory queries.
	MaxQueries int
	// MaxRequests limits network requests, including pagination and failed attempts.
	MaxRequests int
	// MaxCacheAge bounds the age of an explicitly supplied advisory cache.
	MaxCacheAge time.Duration
	// Enabled selects advisory lookup; false performs no queries.
	Enabled bool
	// AllowNetwork permits advisory requests independently of enabling advisory lookup.
	AllowNetwork bool
	// AllowLoopback permits explicit loopback endpoints; private non-loopback
	// destinations remain subject to network policy.
	AllowLoopback bool
}

// Record stores advisory IDs returned for one exact ecosystem, package name
// and version.
type Record struct {
	// Ecosystem identifies the package ecosystem used for exact-coordinate
	// advisory lookup.
	Ecosystem string `json:"ecosystem"`
	// Name is the exact package name used in the cached advisory query.
	Name string `json:"name"`
	// Version is the exact package version used in the cached query.
	Version string `json:"version"`
	// Vulnerabilities lists advisory identities returned for these exact package
	// coordinates.
	Vulnerabilities []ID `json:"vulnerabilities"`
}

// Cache is a versioned set of exact advisory query results with one query
// timestamp.
type Cache struct {
	// Version is 1 for legacy IDs or 2 for explicit classified advisory metadata.
	Version int `json:"version"`
	// QueriedAt is the supplied trusted query time used to assess cache age.
	QueriedAt time.Time `json:"queried_at"`
	// Records contains the exact-coordinate results stored in this cache.
	Records []Record `json:"records"`
}

// ID records an advisory identity and its database modification timestamp.
type ID struct {
	// ID is the advisory identity reported by the database.
	ID string `json:"id"`
	// Modified retains the advisory modification timestamp reported by the database.
	Modified string `json:"modified,omitempty"`
	// Kind explicitly classifies a version-2 cached advisory; IDs alone are unclassified.
	Kind string `json:"kind,omitempty"`
	// Source pins the operator-supplied producer and source revision for classified records.
	Source report.AdvisorySource `json:"source,omitzero"`
	// Detail is optional in both cache versions.
	Detail *AdvisoryDetail `json:"detail,omitempty"`
	online bool
}

type query struct {
	Version string `json:"version"`
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Token string `json:"page_token,omitempty"`
}

type response struct {
	Results []struct {
		Vulns []queryID `json:"vulns"`
		Next  string    `json:"next_page_token"`
	} `json:"results"`
}

// Querybatch identities do not carry the classification supplied by a trusted
// enriched cache. Unknown provider fields cannot select a higher-severity rule.
type queryID struct {
	ID       string `json:"id"`
	Modified string `json:"modified,omitempty"`
}

type queryGroup struct {
	q       query
	indices []int
	ids     []ID
	done    bool
	tokens  map[string]struct{}
}

type queryPayload struct {
	Queries []query `json:"queries"`
}

// DefaultOptions returns bounded advisory lookup settings with network access
// and lookup disabled.
func DefaultOptions() Options {
	return Options{
		Endpoint:    "https://api.osv.dev/v1/querybatch",
		Timeout:     defaultTimeout,
		MaxQueries:  defaultMaxQueries,
		MaxRequests: defaultMaxRequests,
		MaxCacheAge: defaultCacheAge,
	}
}

// ParseCache decodes a bounded versioned exact-query cache, rejecting
// ambiguous JSON and invalid coordinates.
func ParseCache(data []byte) (Cache, error) {
	var c Cache
	if len(data) > maxResponse {
		return c, errors.New("cache too large")
	}

	// The byte bound also bounds the number of JSON nodes. A cache can contain
	// more nodes than one provider page while retaining identical strict parsing.
	shape, err := jsonconfig.ParseWithNodeLimit(context.Background(), string(data), len(data))
	if err != nil || cacheAliases(shape) {
		return c, errors.New("invalid cache JSON")
	}

	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()

	// Decode the timestamp with the same grammar as classified reports.
	wire := struct {
		*Cache
		QueriedAt string `json:"queried_at"`
	}{Cache: &c}
	if d.Decode(&wire) != nil || c.Version != 1 && c.Version != 2 || c.Records == nil || !validCacheMetadataShape(shape, c.Version) {
		return c, errors.New("invalid cache schema")
	}

	c.QueriedAt, err = report.ParseTimestamp(wire.QueriedAt)
	if err != nil || c.QueriedAt.IsZero() {
		return c, errors.New("invalid cache query time")
	}

	if err := validateCacheRecords(c); err != nil {
		return c, err
	}

	return c, nil
}

// Check preserves every selected dependency and every query outcome in its report.
// Incomplete pages never become a clean answer; prior positive matches survive.
func Check(ctx context.Context, deps report.DependencyReport, o Options, now time.Time) (report.VulnerabilityReport, error) {
	return CheckWithin(ctx, deps, o, now, o.MaxRequests)
}

// CheckWithin applies an additional network request limit without limiting cache
// lookups. A nonpositive limit permits cache lookups only.
func CheckWithin(ctx context.Context, deps report.DependencyReport, o Options, now time.Time, requestLimit int) (report.VulnerabilityReport, error) {
	r := report.VulnerabilityReport{
		Enabled:      o.Enabled,
		Source:       "disabled",
		Completeness: report.Complete,
		Queries:      []report.VulnerabilityQuery{},
		Matches:      []report.Vulnerability{},
		Limitations:  []string{"Exact captured coordinates only; not dependency reachability, integrity, full install closure or proof that a package is installed.", "The bundled advisory subset supplies positive matches only. A supplied cache covers only its exact records and age.", "Malicious-package classification requires explicit version-2 cache metadata and operator-trusted provenance. ID prefixes and ordinary querybatch responses are not malware classification. Source URLs are never fetched."},
	}
	if err := o.Validate(); err != nil {
		return r, err
	}

	o.MaxRequests = min(o.MaxRequests, max(0, requestLimit))

	if !o.Enabled {
		return r, nil
	}

	if ctx == nil {
		return r, errors.New("nil context")
	}

	r.Source = "OSV-querybatch"
	if !o.AllowNetwork && len(o.Offline) == 0 {
		r.Source = "bundled-osv"
	}

	r.QueriedAt = now.UTC().Format(time.RFC3339Nano)

	cached, cachedAt := prepareCache(o, now, &r)
	if o.Snapshot != nil {
		r.Source = "osv-ecosystem-snapshot"

		r.Snapshots = append([]report.AdvisorySnapshot(nil), o.Snapshot.provenance...)
	}

	for _, m := range deps.Manifests {
		if !m.InventoryComplete() {
			r.Completeness = report.Partial
		}
	}

	groups := groupQueries(deps, o, &r)

	set := func(g *queryGroup, status string) { setQueryStatus(g, status, &r) }
	fallback := func(g *queryGroup, status string) {
		if x, ok := cached[key(g.q.Package.Ecosystem, g.q.Package.Name, g.q.Version)]; ok {
			// A report and its exported cache have one timestamp. Use the oldest
			// included source so a network fallback cannot renew cached answers.
			r.QueriedAt = cachedAt.UTC().Format(time.RFC3339Nano)

			// A full coordinate can still receive details for retained IDs.
			// Never turn discarded positive evidence into a complete answer.
			if merged := g.mergeCached(x.Vulnerabilities); status != statusResultLimit {
				status = merged
			}
		}

		set(g, status)
	}

	// A classified cache is authoritative for both advisory kinds. Prefer its
	// fresh exact answers; an ordinary online response cannot replace malware
	// classification or turn a missing classified coordinate into a clean one.
	if r.ClassifiedCache {
		for _, g := range groups {
			if ctx.Err() != nil {
				break
			}

			if _, ok := cached[key(g.q.Package.Ecosystem, g.q.Package.Name, g.q.Version)]; ok {
				fallback(g, statusNotCached)
			}
		}
	}

	if o.Snapshot != nil {
		lookupSnapshot(ctx, groups, o.Snapshot, cached, set, fallback)
	} else {
		requests := 0
		for start := 0; start < len(groups); start += queryBatchSize {
			queryBatch(ctx, groups[start:min(start+queryBatchSize, len(groups))], o, &requests, set, fallback)
		}

		if o.AllowNetwork {
			loadOnlineDetails(ctx, groups, o, requests)
		}
	}

	applyBundledFallback(ctx, groups, &r)
	collectMatches(groups, &r)
	markClassificationGaps(&r)

	return r, nil
}

// Export builds a validated exact-query cache from completed or cached report
// queries using the oldest included query time. It does not encode JSON or
// renew cached answers.
func Export(r report.VulnerabilityReport) (Cache, error) {
	if r.ClassifiedCache {
		if err := r.ValidateMetadata(); err != nil {
			return Cache{}, err
		}
	}

	at, err := report.ParseTimestamp(r.QueriedAt)
	if err != nil || at.IsZero() {
		return Cache{}, errors.New("report has no query time")
	}

	if err := validateExportAssociations(r); err != nil {
		return Cache{}, err
	}

	c := Cache{Version: 1, QueriedAt: at, Records: []Record{}}
	if r.ClassifiedCache {
		c.Version = 2
	}

	c.Records = exportRecords(r)
	if err := validateCacheRecords(c); err != nil {
		return Cache{}, err
	}

	b, err := json.Marshal(c)
	if err != nil {
		return Cache{}, err
	}

	if len(b) > maxResponse {
		return Cache{}, errors.New("export exceeds cache limit")
	}

	return c, nil
}

// Validate checks lookup budgets, endpoint policy and explicit cache or
// network configuration without querying a service.
func (o Options) Validate() error {
	if err := o.validateLimits(); err != nil {
		return err
	}

	if err := o.validateMode(); err != nil {
		return err
	}

	if o.AllowNetwork {
		fo := fetch.DefaultOptions()
		fo.Enabled = true

		fo.AllowLoopback = o.AllowLoopback
		if _, err := fetch.ResolveTarget(o.Endpoint, fo); err != nil {
			return errors.New("invalid OSV endpoint")
		}
	}

	if len(o.Offline) > maxResponse {
		return errors.New("offline vulnerability cache limit")
	}

	if len(o.Offline) > 0 {
		if _, err := ParseCache(o.Offline); err != nil {
			return err
		}
	}

	return nil
}

func (o Options) validateLimits() error {
	for _, bound := range []struct{ value, minimum, maximum int64 }{
		{value: int64(o.Timeout), minimum: 1, maximum: int64(maxOSVTimeout)}, {
			value:   int64(o.MaxQueries),
			minimum: 1,
			maximum: maxQueries,
		}, {
			value:   int64(o.MaxRequests),
			minimum: 1,
			maximum: maxRequests,
		}, {
			value:   int64(o.MaxCacheAge),
			minimum: int64(minCacheAge),
			maximum: int64(maxCacheAge),
		},
	} {
		if bound.value < bound.minimum || bound.value > bound.maximum {
			return errors.New("invalid vulnerability limits")
		}
	}

	return nil
}

func (o Options) validateMode() error {
	if !o.Enabled && (o.AllowNetwork || o.AllowLoopback || o.Snapshot != nil || len(o.Offline) > 0 || o.RootCAs != nil) {
		return errors.New("vulnerability options require enabling checks")
	}

	if o.Snapshot != nil && o.AllowNetwork {
		return errors.New("OSV ecosystem snapshots require offline mode")
	}

	return nil
}

// Online pages and cache fallback spend the same coordinate inventory. Keep
// earlier positive evidence and admit only the remaining bounded prefix.
func (g *queryGroup) appendResults(values []ID) bool {
	n := min(len(values), maxCoordinateResults-len(g.ids))
	g.ids = append(g.ids, values[:n]...)

	return n == len(values)
}

// A partial page contains IDs, not complete advisory details. Preserve live
// positives, enriching only matching revisions of the same coordinate.
func (g *queryGroup) mergeCached(values []ID) string {
	if len(g.ids) == 0 {
		if !g.appendResults(values) {
			return statusResultLimit
		}

		return report.OutcomeCached
	}

	byID := make(map[string]ID, len(values))
	for _, v := range values {
		byID[v.ID] = v
	}

	status := report.OutcomeCached

	for i := range g.ids {
		live := &g.ids[i]

		v, ok := byID[live.ID]
		if !ok {
			continue
		}

		if !compatibleRevisions(live.Modified, v.Modified) {
			status = "cache_revision_conflict"
			continue
		}

		if live.Modified == "" {
			live.Modified = v.Modified
		}

		if v.Detail != nil {
			live.Detail, live.online = v.Detail, false
		}
	}

	if !g.appendResults(values) {
		return statusResultLimit
	}

	return status
}

func compatibleRevisions(a, b string) bool {
	if a == "" || b == "" || a == b {
		return true
	}

	left, err := report.ParseTimestamp(a)
	right, otherErr := report.ParseTimestamp(b)

	return err == nil && otherErr == nil && left.Equal(right)
}

func safeID(s string) bool {
	return textmatch.Token(s, maxAdvisoryIDBytes, "._:-") && textmatch.Alnum(s[0])
}

func validateCacheRecords(cache Cache) error {
	if len(cache.Records) > maxCacheRecords {
		return errors.New("cache record limit")
	}

	seen := map[coordinateKey]struct{}{}

	for _, r := range cache.Records {
		if !cacheRecordValid(r) {
			return errors.New("invalid cache record")
		}

		k := key(r.Ecosystem, r.Name, r.Version)
		if _, duplicate := seen[k]; duplicate {
			return errors.New("duplicate cache record")
		}

		seen[k] = struct{}{}

		ids := map[string]ID{}

		for _, v := range r.Vulnerabilities {
			if !safeID(v.ID) {
				return errors.New("invalid vulnerability id")
			}

			if err := validateCachedMetadata(v, cache); err != nil {
				return err
			}

			if previous, exists := ids[v.ID]; exists && (cache.Version == 2 || previous.Detail != nil || v.Detail != nil) && !sameCachedID(previous, v) {
				return errors.New("conflicting advisory metadata")
			}

			ids[v.ID] = v
		}
	}

	return nil
}

func cacheRecordValid(r Record) bool {
	return r.Ecosystem != "" && r.Name != "" && r.Version != "" && len(r.Name) <= report.MaxAdvisoryCoordinateBytes && len(r.Version) <= report.MaxAdvisoryCoordinateBytes && r.Vulnerabilities != nil && len(r.Vulnerabilities) <= maxCoordinateResults
}

func prepareCache(o Options, now time.Time, r *report.VulnerabilityReport) (map[coordinateKey]Record, time.Time) {
	cached := map[coordinateKey]Record{}

	var queriedAt time.Time

	if len(o.Offline) > 0 {
		c, _ := ParseCache(o.Offline)
		r.ClassifiedCache = c.Version == 2
		age := now.Sub(c.QueriedAt)

		if age >= 0 && age <= o.MaxCacheAge {
			queriedAt = c.QueriedAt
			for _, x := range c.Records {
				cached[key(x.Ecosystem, x.Name, x.Version)] = x
			}
		}

		h := sha256.Sum256(o.Offline)

		r.DatabaseSHA256 = hex.EncodeToString(h[:])
		if !o.AllowNetwork {
			r.Source = "operator-exact-query-cache"
			r.QueriedAt = c.QueriedAt.Format(time.RFC3339Nano)
		}
	}

	return cached, queriedAt
}

func groupQueries(deps report.DependencyReport, o Options, r *report.VulnerabilityReport) []*queryGroup {
	groups := make([]*queryGroup, 0)
	byKey := map[coordinateKey]*queryGroup{}

	for _, d := range deps.Declarations {
		qi := len(r.Queries)
		q := report.VulnerabilityQuery{
			DependencyID: d.ID,
			Ecosystem:    d.Ecosystem,
			Name:         d.Module,
			Version:      d.DeclaredVersion,
			Status:       statusPending,
		}

		exact := d.VersionSemantics == report.VersionExactLockfile || d.VersionSemantics == report.VersionExactDeclaration
		if !exact {
			q.Status = statusUnresolvedVersion
			r.Completeness = report.Partial
			r.Queries = append(r.Queries, q)

			continue
		}

		k := key(d.Ecosystem, d.Module, d.DeclaredVersion)
		g := byKey[k]

		if g == nil && len(groups) >= o.MaxQueries {
			q.Status = statusQueryLimit
			r.Completeness = report.Partial
			r.Queries = append(r.Queries, q)

			continue
		}

		r.Queries = append(r.Queries, q)

		if g == nil {
			g = &queryGroup{tokens: map[string]struct{}{}}
			g.q.Package.Name = d.Module
			g.q.Package.Ecosystem = d.Ecosystem
			g.q.Version = d.DeclaredVersion
			byKey[k] = g
			groups = append(groups, g)
		}

		g.indices = append(g.indices, qi)
	}

	return groups
}

func setQueryStatus(g *queryGroup, status string, r *report.VulnerabilityReport) {
	for _, i := range g.indices {
		r.Queries[i].Status = status
	}

	g.done = true

	if !report.AdvisoryQueryComplete(status) {
		r.Completeness = report.Partial
	}
}

func queryBatch(ctx context.Context, batch []*queryGroup, o Options, requests *int, set, fallback func(*queryGroup, string)) {
	for {
		pending, payload := pendingQueries(batch)

		if len(pending) == 0 {
			break
		}

		if ctx.Err() != nil {
			setPending(pending, report.OutcomeCancelled, set)

			break
		}

		if !o.AllowNetwork {
			setPending(pending, statusNotCached, fallback)

			break
		}

		if *requests >= o.MaxRequests {
			setPending(pending, statusRequestLimit, fallback)

			break
		}

		data, _ := json.Marshal(payload)
		*requests++

		body, err := fetch.PostJSON(ctx, o.Endpoint, data, advisoryFetchOptions(o))
		if ctx.Err() != nil {
			setPending(pending, report.OutcomeCancelled, set)

			break
		}

		if err != nil {
			setPending(pending, statusProviderFailed, fallback)

			continue
		}

		out, valid := decodeQueryResponse(ctx, body, len(pending))
		if ctx.Err() != nil {
			setPending(pending, report.OutcomeCancelled, set)

			break
		}

		if !valid {
			setPending(pending, statusInvalidResponse, fallback)

			continue
		}

		applyQueryResponse(out, pending, set, fallback)
	}
}

func pendingQueries(batch []*queryGroup) ([]*queryGroup, queryPayload) {
	pending := make([]*queryGroup, 0)
	payload := queryPayload{Queries: []query{}}

	for _, g := range batch {
		if !g.done {
			pending = append(pending, g)
			payload.Queries = append(payload.Queries, g.q)
		}
	}

	return pending, payload
}

func setPending(groups []*queryGroup, status string, set func(*queryGroup, string)) {
	for _, g := range groups {
		set(g, status)
	}
}

func decodeQueryResponse(ctx context.Context, body []byte, count int) (response, bool) {
	shape, err := jsonconfig.Parse(ctx, string(body))
	if err != nil || validateResponseShape(shape, count) != nil {
		return response{}, false
	}

	var out response
	if err := json.Unmarshal(body, &out); err != nil || out.Results == nil || len(out.Results) != count {
		return response{}, false
	}

	return out, validQueryResults(out)
}

func validQueryResults(out response) bool {
	valid := true

	for _, res := range out.Results {
		if len(res.Next) > maxPageTokenBytes || len(res.Vulns) > maxPageResults {
			valid = false
		}

		for _, v := range res.Vulns {
			if !safeID(v.ID) || len(v.Modified) > maxModifiedTimeBytes {
				valid = false
			}
		}
	}

	return valid
}

func applyQueryResponse(out response, pending []*queryGroup, set, fallback func(*queryGroup, string)) {
	for i, g := range pending {
		res := out.Results[i]

		ids := make([]ID, len(res.Vulns))
		for i, v := range res.Vulns {
			ids[i] = ID{ID: v.ID, Modified: v.Modified, online: true}
		}

		if !g.appendResults(ids) {
			fallback(g, statusResultLimit)

			continue
		}

		if res.Next == "" {
			set(g, report.OutcomeCompleted)
		} else if _, seen := g.tokens[res.Next]; seen {
			fallback(g, statusPaginationLoop)
		} else {
			g.tokens[res.Next] = struct{}{}
			g.q.Token = res.Next
		}
	}
}

func collectMatches(groups []*queryGroup, r *report.VulnerabilityReport) {
	for _, g := range groups {
		seen := map[string]struct{}{}
		for _, v := range g.ids {
			if _, duplicate := seen[v.ID]; duplicate {
				continue
			}

			seen[v.ID] = struct{}{}

			ids := make([]string, 0, len(g.indices))
			for _, i := range g.indices {
				ids = append(ids, r.Queries[i].DependencyID)
			}

			match := report.Vulnerability{
				ID:               v.ID,
				DependencyIDs:    ids,
				DatabaseModified: v.Modified,
				Kind:             v.Kind,
				Source:           v.Source,
			}
			if v.Detail != nil {
				match.Aliases = append([]string(nil), v.Detail.Aliases...)
				match.Summary, match.Severity = v.Detail.Summary, v.Detail.Severity
			}

			r.Matches = append(r.Matches, match)
		}
	}

	sort.Slice(r.Matches, func(i, j int) bool {
		if r.Matches[i].ID != r.Matches[j].ID {
			return r.Matches[i].ID < r.Matches[j].ID
		}

		return r.Matches[i].DependencyIDs[0] < r.Matches[j].DependencyIDs[0]
	})
}

// A detached match must not silently become a negative cache answer.
// Include incomplete queries here even though their results are not exported.
func validateExportAssociations(r report.VulnerabilityReport) error {
	coordinates := make(map[string]coordinateKey, len(r.Queries))
	for _, q := range r.Queries {
		k := key(q.Ecosystem, q.Name, q.Version)
		if previous, ok := coordinates[q.DependencyID]; ok && previous != k {
			return errors.New("ambiguous dependency coordinates")
		}

		coordinates[q.DependencyID] = k
	}

	for _, match := range r.Matches {
		if len(match.DependencyIDs) == 0 {
			return errors.New("advisory has no dependency")
		}

		for _, id := range match.DependencyIDs {
			if _, ok := coordinates[id]; id == "" || !ok {
				return errors.New("advisory references an unknown dependency")
			}
		}
	}

	return nil
}

func exportRecords(r report.VulnerabilityReport) []Record {
	byDependency := map[string][]ID{}

	for _, match := range r.Matches {
		id := ID{ID: match.ID, Modified: match.DatabaseModified, Kind: match.Kind, Source: match.Source}
		if match.Summary != "" || match.Severity != "" || len(match.Aliases) != 0 {
			id.Detail = &AdvisoryDetail{Summary: match.Summary, Severity: match.Severity, Aliases: append([]string(nil), match.Aliases...)}
		}

		for _, dep := range match.DependencyIDs {
			byDependency[dep] = append(byDependency[dep], id)
		}
	}

	records := make([]Record, 0)
	positions := map[coordinateKey]int{}
	seen := map[int]map[string]ID{}

	for _, q := range r.Queries {
		if q.Status != report.OutcomeCached && (q.Status != report.OutcomeCompleted || r.ClassifiedCache) {
			continue
		}

		coordinate := key(q.Ecosystem, q.Name, q.Version)

		at, exists := positions[coordinate]
		if !exists {
			at = len(records)
			positions[coordinate] = at

			records = append(records, Record{
				Ecosystem:       q.Ecosystem,
				Name:            q.Name,
				Version:         q.Version,
				Vulnerabilities: []ID{},
			})
			seen[at] = map[string]ID{}
		}

		for _, v := range byDependency[q.DependencyID] {
			if previous, exists := seen[at][v.ID]; exists {
				legacy := previous.Kind == "" && v.Kind == "" && previous.Source == (report.AdvisorySource{}) && v.Source == (report.AdvisorySource{}) && previous.Detail == nil && v.Detail == nil
				if legacy || sameCachedID(previous, v) {
					continue
				}
			}

			records[at].Vulnerabilities = append(records[at].Vulnerabilities, v)
			seen[at][v.ID] = v
		}
	}

	return records
}

// Keep components distinct even for control characters supplied through the API.
type coordinateKey struct {
	ecosystem, name, version string
}

func key(e, n, v string) coordinateKey { return coordinateKey{e, n, v} }

func validateResponseShape(root *jsonconfig.Node, count int) error {
	if root == nil || root.Kind != jsonconfig.KindObject || root.Get(fieldError) != nil || fieldAliases(root, fieldResults, fieldError) {
		return errors.New("invalid response")
	}

	results := root.Get(fieldResults)
	if results == nil || results.Kind != jsonconfig.KindArray || len(results.Elements) != count {
		return errors.New("invalid results")
	}

	for _, item := range results.Elements {
		if err := validateResultShape(item); err != nil {
			return err
		}
	}

	return nil
}

func validateResultShape(item *jsonconfig.Node) error {
	if item == nil || item.Kind != jsonconfig.KindObject || item.Get(fieldError) != nil || fieldAliases(item, fieldVulns, fieldNextPageToken, fieldError) {
		return errors.New("invalid result")
	}

	if n := item.Get(fieldNextPageToken); n != nil && n.Kind != jsonconfig.KindString {
		return errors.New("invalid token")
	}

	return validateVulnerabilityShapes(item.Get(fieldVulns))
}

func validateVulnerabilityShapes(n *jsonconfig.Node) error {
	if n != nil {
		if n.Kind != jsonconfig.KindArray {
			return errors.New("invalid vulnerabilities")
		}

		for _, v := range n.Elements {
			if err := validateVulnerabilityShape(v); err != nil {
				return err
			}
		}
	}

	return nil
}

func validateVulnerabilityShape(v *jsonconfig.Node) error {
	if v.Kind != jsonconfig.KindObject || fieldAliases(v, fieldID, fieldModified) {
		return errors.New("invalid vulnerability")
	}

	id, ok := v.Get(fieldID).Text()
	if !ok || !safeID(id) {
		return errors.New("invalid vulnerability id")
	}

	if m := v.Get(fieldModified); m != nil && m.Kind != jsonconfig.KindString {
		return errors.New("invalid timestamp")
	}

	return nil
}

// encoding/json folds struct field names. Reject aliases before decoding so
// validation and the consumed advisory/cache values cannot disagree.
func fieldAliases(n *jsonconfig.Node, fields ...string) bool {
	if n == nil {
		return false
	}

	for _, member := range n.Members {
		for _, field := range fields {
			if member.Key != field && strings.EqualFold(member.Key, field) {
				return true
			}
		}
	}

	return false
}

func cacheAliases(root *jsonconfig.Node) bool {
	if fieldAliases(root, fieldVersion, fieldQueriedAt, fieldRecords) {
		return true
	}

	if records := root.Get(fieldRecords); records != nil {
		for _, record := range records.Elements {
			if fieldAliases(record, fieldEcosystem, fieldName, fieldVersion, fieldVulnerabilities) {
				return true
			}

			if vulnerabilities := record.Get(fieldVulnerabilities); vulnerabilities != nil {
				for _, vulnerability := range vulnerabilities.Elements {
					if fieldAliases(vulnerability, fieldID, fieldModified, fieldKind, fieldSource, fieldDetail) ||
						fieldAliases(vulnerability.Get(fieldSource), fieldName, fieldURL, fieldRevision) ||
						fieldAliases(vulnerability.Get(fieldDetail), fieldSummary, fieldAdvisoryAliases, fieldSeverity) {
						return true
					}
				}
			}
		}
	}

	return false
}
