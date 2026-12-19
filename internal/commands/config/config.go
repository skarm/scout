// Package config translates an explicitly supplied, configuration document into
// caller-owned scanner and policy options. Parsing never reads files or targets.
package config

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/skarm/scout"
	"github.com/skarm/scout/fetch"
	"github.com/skarm/scout/internal/commands/compat"
	sigcheck "github.com/skarm/scout/internal/signatures"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/osv"
	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"
	"github.com/skarm/scout/review"
)

// Grants come from the current invocation, never from the config document.
type Grants struct{ Download, VulnerabilityNetwork, SourceUpload bool }

// RepositoryPolicy pins a signed package outside the worktree.
type RepositoryPolicy struct {
	File      string `json:"pack"`
	Store     string `json:"pack_store"`
	Key       string `json:"key"`
	Publisher string `json:"publisher"`
	Version   int    `json:"version"`
	SHA256    string `json:"sha256"`
}

type Settings struct {
	Files, Changes, Format                                   string
	RepositoryPolicies                                       map[string]RepositoryPolicy
	limitsSet                                                *limits
	configured                                               map[string]bool
	captureFilesSet, runFilesSet                             bool
	Scanner                                                  scout.Options
	Policy                                                   policy.Options
	BaselinePath, OSVCachePath, ExtraRulesPath, RulepackPath string
	OSVSnapshotDir                                           string
	RemotePins                                               map[string]scout.RemotePin
	Reviewer                                                 *Reviewer
}

// Reviewer preserves the operator's declarative provider settings until all
// invocation patches are applied. Resolving credentials is a separate phase.
type Reviewer struct {
	Provider review.ProviderSpec
	Settings review.Options
}

// Pointer patches distinguish an absent value from an explicit zero or false.
// Numeric budgets remain exact; the scanner constructor owns budget validation.
type document struct {
	RepositoryPolicies map[string]RepositoryPolicy `json:"repository_policies"`
	Scan               scanOptions                 `json:"scan"`
	Repository         struct {
		Files   *string `json:"files"`
		Changes *string `json:"changes"`
	} `json:"repository"`
	Output struct {
		Format *string `json:"format"`
	} `json:"output"`
	Execution       concurrency          `json:"execution"`
	Policy          *policyPatch         `json:"policy"`
	Limits          *limits              `json:"limits"`
	Signatures      *signatures          `json:"signatures"`
	Download        *download            `json:"download"`
	RemotePins      map[string]remotePin `json:"remote_pins"`
	Review          *reviewPatch         `json:"review"`
	Vulnerabilities *vulnerabilities     `json:"vulnerabilities"`
}

type scanOptions struct {
	Profile  *scout.Profile      `json:"profile"`
	Checks   *checks             `json:"checks"`
	Harness  *string             `json:"harness"`
	Coverage *policy.ScopePolicy `json:"coverage"`
}
type checks struct {
	Patterns *bool `json:"patterns"`
	Python   *bool `json:"python"`
	YAML     *bool `json:"yaml"`
	TOML     *bool `json:"toml"`
	YARA     *bool `json:"yara"`
}
type concurrency struct {
	Timeout       *string `json:"timeout"`
	ParserTimeout *string `json:"parser_timeout"`
	Targets       *int    `json:"target_workers"`
	Workers       *int    `json:"workers"`
}
type policyPatch struct {
	FailAt               *report.Severity `json:"fail_on"`
	ReviewBelowThreshold *bool            `json:"review_below_threshold"`
	Baseline             *string          `json:"baseline"`
	AllowGlobs           *bool            `json:"allow_globs"`
}
type limits struct {
	MaxCaptureFiles    *int              `json:"files"`
	MaxCaptureEntries  *int              `json:"entries"`
	MaxCaptureBytes    *int64            `json:"size"`
	MaxExtractedBytes  *int64            `json:"extracted_size"`
	MaxServiceRequests *int              `json:"service_requests"`
	MaxEntries         *int              `json:"per_target_entries"`
	MaxFiles           *int              `json:"per_target_files"`
	MaxFileBytes       *int64            `json:"file_size"`
	MaxTotalBytes      *int64            `json:"per_target_size"`
	MaxArchiveBytes    *int64            `json:"archive_size"`
	MaxPathBytes       *int              `json:"path_size"`
	MaxDepth           *int              `json:"depth"`
	Extraction         *extractionLimits `json:"extract"`
	Analysis           *analysisLimits   `json:"analysis"`
}
type extractionLimits struct {
	MaxDepth       *int   `json:"depth"`
	MaxObjects     *int   `json:"objects"`
	MaxEntries     *int   `json:"entries"`
	MaxObjectBytes *int64 `json:"object_size"`
	MaxTotalBytes  *int64 `json:"size"`
}
type analysisLimits struct {
	MaxOperations     *uint64 `json:"operations"`
	MaxMatchesPerRule *int    `json:"matches_per_rule"`
	MaxFindings       *int    `json:"findings"`
}
type signatures struct {
	RulesFile      *string `json:"rules_file"`
	RulepackFile   *string `json:"rulepack_file"`
	RulepackSHA256 *string `json:"rulepack_sha256"`
	Timeout        *string `json:"timeout"`
}
type download struct {
	Timeout       *string `json:"timeout"`
	AllowLoopback *bool   `json:"allow_loopback"`
}
type remotePin struct {
	Revision string `json:"revision"`
	SHA256   string `json:"sha256"`
}
type reviewPatch struct {
	Provider         string  `json:"provider"`
	Endpoint         string  `json:"endpoint"`
	Model            string  `json:"model"`
	KeyEnv           *string `json:"key_env"`
	AWSRegion        *string `json:"aws_region"`
	AccessKeyEnv     *string `json:"access_key_env"`
	SecretKeyEnv     *string `json:"secret_key_env"`
	SessionEnv       *string `json:"session_token_env"`
	AllowLoopback    *bool   `json:"allow_loopback"`
	Quality          *bool   `json:"quality"`
	MaxRequests      *int    `json:"max_requests"`
	MaxInputBytes    *int    `json:"max_input_bytes"`
	MaxOutputTokens  *int    `json:"max_output_tokens"`
	MaxResponseBytes *int    `json:"max_response_bytes"`
	Timeout          *string `json:"timeout"`
}
type vulnerabilities struct {
	Endpoint      *string `json:"endpoint"`
	Cache         *string `json:"cache"`
	SnapshotDir   *string `json:"snapshot_dir"`
	AllowLoopback *bool   `json:"allow_loopback"`
	MaxRequests   *int    `json:"max_requests"`
}

func DefaultSettings() Settings {
	return Settings{Scanner: scout.DefaultOptions(), Policy: policy.Options{FailAt: report.High}}
}

func (s *Settings) Resolve(lookupEnv func(string) (string, bool)) error {
	values := map[string]string{"profile": string(s.Scanner.Profile), "review": strconv.FormatBool(s.Reviewer != nil), "allow-source-upload": strconv.FormatBool(s.Reviewer != nil && s.Reviewer.Settings.AllowSourceUpload)}
	if err := compat.ReviewRules().Validate(values, "--"); err != nil {
		return err
	}

	if s.Reviewer == nil {
		return nil
	}

	if err := s.Reviewer.Settings.Validate(); err != nil {
		return err
	}

	provider, err := s.Reviewer.Provider.Build(lookupEnv)
	if err != nil {
		return err
	}

	s.Scanner.Review = &scout.ReviewOptions{Provider: provider, Settings: s.Reviewer.Settings}

	return nil
}

// Parse does not infer permissions, discover credentials or open configured
// paths. Callers load the returned baseline, rules and cache paths explicitly.
func Parse(data []byte, grants Grants) (Settings, error) {
	doc, err := decode(data)
	if err != nil {
		return Settings{}, err
	}

	s := DefaultSettings()
	if err := doc.apply(&s); err != nil {
		return Settings{}, err
	}

	if err := doc.services(&s, grants); err != nil {
		return Settings{}, err
	}

	return s, nil
}

// ParsePolicy reads only the admission policy from an operator configuration.
// Scanner options and service configuration are not applied.
func ParsePolicy(data []byte) (policy.Options, string, error) {
	doc, err := decode(data)
	if err != nil {
		return policy.Options{}, "", err
	}

	settings := DefaultSettings()
	err = doc.applyPolicy(&settings)

	return settings.Policy, settings.BaselinePath, err
}

func decode(data []byte) (document, error) {
	var doc document
	if len(data) > jsonconfig.MaxBytes {
		return doc, errors.New("config exceeds byte limit")
	}

	root, err := parseDocument(data)
	if err != nil {
		return doc, errors.New("invalid JSON or YAML configuration")
	}

	v, err := documentValue(root, reflect.TypeFor[document]())
	if err != nil {
		return doc, err
	}

	data, err = json.Marshal(v)
	if err != nil || json.Unmarshal(data, &doc) != nil {
		return document{}, errors.New("invalid config value type")
	}

	return doc, nil
}

func assign[T any](dst *T, patch *T) {
	if patch != nil {
		*dst = *patch
	}
}

func duration(dst *time.Duration, patch *string, maximum time.Duration) error {
	if patch == nil {
		return nil
	}

	value, err := time.ParseDuration(*patch)
	if err != nil || value <= 0 || value > maximum {
		return errors.New("invalid config duration")
	}

	*dst = value

	return nil
}

func (d document) apply(s *Settings) error {
	s.RepositoryPolicies = d.RepositoryPolicies
	for _, mode := range []*string{d.Repository.Files, d.Repository.Changes} {
		if mode != nil && !slices.Contains(Choices("files"), *mode) {
			return errors.New("invalid repository selection")
		}
	}

	assign(&s.Files, d.Repository.Files)
	assign(&s.Changes, d.Repository.Changes)

	if d.Output.Format != nil {
		if !slices.Contains(Choices("format"), *d.Output.Format) {
			return errors.New("invalid output format")
		}

		s.Format = *d.Output.Format
	}

	if err := duration(&s.Scanner.Limits.Analysis.ParserTimeout, d.Execution.ParserTimeout, frontend.MaxTimeout); err != nil {
		return err
	}

	s.limitsSet = d.Limits
	s.configured = map[string]bool{
		"profile": d.Scan.Profile != nil, "checks": d.Scan.Checks != nil, "timeout": d.Execution.Timeout != nil,
		"workers":        d.Execution.Workers != nil,
		"target-workers": d.Execution.Targets != nil,
		"coverage":       d.Scan.Coverage != nil,
		"fail-on":        d.Policy != nil && d.Policy.FailAt != nil,
	}
	assign(&s.Scanner.Profile, d.Scan.Profile)

	if err := d.applyChecks(&s.Scanner); err != nil {
		return err
	}

	{
		assign(&s.Scanner.Concurrency.Targets, d.Execution.Targets)
		assign(&s.Scanner.Concurrency.Workers, d.Execution.Workers)
	}

	assign(&s.Scanner.Harness.Host, d.Scan.Harness)

	if err := s.Scanner.Harness.Validate(); err != nil {
		return err
	}

	if err := duration(&s.Scanner.Limits.Timeout, d.Execution.Timeout, scout.MaxScanTimeout); err != nil {
		return err
	}

	if d.Limits != nil {
		s.captureFilesSet = d.Limits.MaxFiles != nil
		s.runFilesSet = d.Limits.MaxCaptureFiles != nil

		d.Limits.apply(&s.Scanner.Limits)
	}

	return d.applyPolicyAndSignatures(s)
}

func (d document) applyPolicyAndSignatures(s *Settings) error {
	if err := d.applyPolicy(s); err != nil {
		return err
	}

	if d.Signatures != nil {
		assign(&s.ExtraRulesPath, d.Signatures.RulesFile)
		assign(&s.RulepackPath, d.Signatures.RulepackFile)
		assign(&s.Scanner.Signatures.RulepackSHA256, d.Signatures.RulepackSHA256)

		if err := duration(&s.Scanner.Signatures.Timeout, d.Signatures.Timeout, sigcheck.MaxTimeout); err != nil {
			return err
		}
	}

	return d.applyPins(s)
}

func (d document) applyPolicy(s *Settings) error {
	assign(&s.Policy.Scope, d.Scan.Coverage)

	if d.Policy != nil {
		assign(&s.Policy.FailAt, d.Policy.FailAt)
		assign(&s.Policy.ReviewBelowThreshold, d.Policy.ReviewBelowThreshold)
		assign(&s.Policy.AllowGlobs, d.Policy.AllowGlobs)
		assign(&s.BaselinePath, d.Policy.Baseline)
	}

	if _, err := policy.New(s.Policy); err != nil {
		return errors.New("invalid config policy")
	}

	return nil
}

func (d document) applyChecks(o *scout.Options) error {
	switch o.Profile {
	case scout.Standard, scout.Review:
	case scout.Custom:
		c := &scout.Checks{Patterns: true, Python: true, YAML: true, TOML: true, YARA: true}
		assign(&c.Patterns, d.Scan.Checks.Patterns)
		assign(&c.Python, d.Scan.Checks.Python)
		assign(&c.YAML, d.Scan.Checks.YAML)
		assign(&c.TOML, d.Scan.Checks.TOML)
		assign(&c.YARA, d.Scan.Checks.YARA)
		o.Checks = c
	default:
		return errors.New("unknown config profile")
	}

	return nil
}

func (d document) applyPins(s *Settings) error {
	if d.RemotePins == nil {
		return nil
	}

	s.RemotePins = make(map[string]scout.RemotePin, len(d.RemotePins))
	for address, pin := range d.RemotePins {
		if _, err := scout.Remote(address, scout.RemotePin{}); err != nil {
			return errors.New("invalid remote pin URL")
		}

		v := fetch.DefaultOptions()

		v.Enabled, v.Revision, v.ExpectedSHA256 = true, pin.Revision, pin.SHA256
		if err := v.Validate(); err != nil {
			return errors.New("remote pin requires a full revision or SHA-256")
		}

		s.RemotePins[address] = scout.RemotePin{Revision: pin.Revision, SHA256: pin.SHA256}
	}

	return nil
}

func (d document) services(s *Settings, grants Grants) error {
	if d.Download != nil && !grants.Download {
		return errors.New("download config requires the download grant")
	}

	if grants.Download {
		opts := fetch.DefaultOptions()

		opts.Enabled = true
		if d.Download != nil {
			assign(&opts.AllowLoopback, d.Download.AllowLoopback)

			if err := duration(&opts.Timeout, d.Download.Timeout, fetch.MaxDownloadTimeout); err != nil {
				return err
			}
		}

		s.Scanner.Download = &opts
	}

	if d.Vulnerabilities != nil {
		if err := d.Vulnerabilities.apply(s, grants); err != nil {
			return err
		}
	}

	if d.Review != nil {
		opts, err := d.Review.options()
		if err != nil {
			return err
		}

		opts.Settings.AllowSourceUpload = grants.SourceUpload
		s.Reviewer = opts
	}

	return nil
}

// BoundImplicitFiles fits only default file counts to the final entry limits.
// Explicitly conflicting counts are left for scanner validation.
func (s *Settings) BoundImplicitFiles(targetFlag, runFlag bool) {
	l := &s.Scanner.Limits
	if !targetFlag && !s.captureFilesSet {
		l.Capture.MaxFiles = min(l.Capture.MaxFiles, l.Capture.MaxEntries)
	}

	if !runFlag && !s.runFilesSet {
		l.MaxCaptureFiles = min(l.MaxCaptureFiles, l.MaxCaptureEntries)
	}
}

func (p *limits) apply(l *scout.Limits) {
	{
		c := p
		assign(&l.Capture.MaxEntries, c.MaxEntries)
		assign(&l.Capture.MaxFiles, c.MaxFiles)
		assign(&l.Capture.MaxFileBytes, c.MaxFileBytes)
		assign(&l.Capture.MaxTotalBytes, c.MaxTotalBytes)
		assign(&l.Capture.MaxArchiveBytes, c.MaxArchiveBytes)
		assign(&l.Capture.MaxPathBytes, c.MaxPathBytes)
		assign(&l.Capture.MaxDepth, c.MaxDepth)
	}

	if e := p.Extraction; e != nil {
		assign(&l.Extraction.MaxDepth, e.MaxDepth)
		assign(&l.Extraction.MaxObjects, e.MaxObjects)
		assign(&l.Extraction.MaxEntries, e.MaxEntries)
		assign(&l.Extraction.MaxObjectBytes, e.MaxObjectBytes)
		assign(&l.Extraction.MaxTotalBytes, e.MaxTotalBytes)
	}

	if a := p.Analysis; a != nil {
		assign(&l.Analysis.MaxOperations, a.MaxOperations)
		assign(&l.Analysis.MaxMatchesPerRule, a.MaxMatchesPerRule)

		assign(&l.Retention.MaxFindings, a.MaxFindings)
	}

	assign(&l.MaxCaptureBytes, p.MaxCaptureBytes)
	assign(&l.MaxExtractedBytes, p.MaxExtractedBytes)
	assign(&l.MaxCaptureFiles, p.MaxCaptureFiles)
	assign(&l.MaxCaptureEntries, p.MaxCaptureEntries)
	assign(&l.MaxServiceRequests, p.MaxServiceRequests)
}

func (p *vulnerabilities) apply(s *Settings, grants Grants) error {
	o := osv.DefaultOptions()
	o.Enabled, o.AllowNetwork = true, grants.VulnerabilityNetwork
	assign(&o.Endpoint, p.Endpoint)
	assign(&o.AllowLoopback, p.AllowLoopback)
	assign(&o.MaxRequests, p.MaxRequests)
	assign(&s.OSVCachePath, p.Cache)
	assign(&s.OSVSnapshotDir, p.SnapshotDir)

	// Validate the configured endpoint even when this invocation has no grant.
	check := o

	check.AllowNetwork = true
	if err := check.Validate(); err != nil {
		return errors.New("invalid vulnerability config")
	}

	s.Scanner.Vulnerabilities = &o

	return nil
}

func (p *reviewPatch) options() (*Reviewer, error) {
	o := review.DefaultOptions()
	o.Enabled, o.AllowSourceUpload = true, true
	assign(&o.QualityPolicy, p.Quality)
	assign(&o.MaxRequests, p.MaxRequests)
	assign(&o.MaxInputBytes, p.MaxInputBytes)

	if err := duration(&o.Timeout, p.Timeout, review.MaxReviewTimeout); err != nil {
		return nil, err
	}

	if err := o.Validate(); err != nil {
		return nil, errors.New("invalid review limits")
	}

	spec := review.DefaultProviderSpec()
	spec.Kind, spec.Endpoint, spec.Model, spec.Timeout = p.Provider, p.Endpoint, p.Model, o.Timeout
	assign(&spec.KeyEnv, p.KeyEnv)
	assign(&spec.Region, p.AWSRegion)
	assign(&spec.AccessEnv, p.AccessKeyEnv)
	assign(&spec.SecretEnv, p.SecretKeyEnv)
	assign(&spec.SessionEnv, p.SessionEnv)
	assign(&spec.AllowLoopback, p.AllowLoopback)
	assign(&spec.MaxOutputTokens, p.MaxOutputTokens)
	assign(&spec.MaxResponseBytes, p.MaxResponseBytes)

	return &Reviewer{Provider: spec, Settings: o}, nil
}

// ExpandBudgets fills only implicit limits. Explicit operator limits remain
// authoritative even when their value equals the built-in default.
func (s *Settings) ExpandBudgets(files, entries int, size int64, flags map[string]bool) {
	var l limits
	if s.limitsSet != nil {
		l = *s.limitsSet
	}

	b := &s.Scanner.Limits

	files = sharedBudget(files, l.MaxCaptureFiles)
	entries = sharedBudget(entries, l.MaxCaptureEntries)

	size = sharedBudget(size, l.MaxCaptureBytes)
	if files > 0 {
		if !flags["per-target-files"] && l.MaxFiles == nil {
			b.Capture.MaxFiles = files
		}

		if l.MaxCaptureFiles == nil {
			b.MaxCaptureFiles = files
		}

		if entries == 0 {
			s.expandInventory(files, flags, l)
		}
	}

	s.fillRemaining(entries, size, flags, l)

	if !flags["max-file-size"] && l.MaxFileBytes == nil {
		b.Capture.MaxFileBytes = min(b.Capture.MaxFileBytes, b.Capture.MaxTotalBytes)
	}
	// A smaller explicit shared budget must also constrain configured limits.
	if flags["max-files"] {
		b.MaxCaptureFiles = min(files, b.MaxCaptureFiles)
	}

	if flags["max-entries"] {
		b.MaxCaptureEntries = min(entries, b.MaxCaptureEntries)
	}

	if flags["max-size"] {
		b.MaxCaptureBytes = min(size, b.MaxCaptureBytes)
	}
}

func (s *Settings) expandInventory(files int, flags map[string]bool, l limits) {
	b := &s.Scanner.Limits

	n := 2 * min(report.MaxArtifactEntries/2, files)
	if !flags["per-target-entries"] && l.MaxEntries == nil {
		b.Capture.MaxEntries = max(b.Capture.MaxEntries, n)
	}

	if !flags["max-entries"] && l.MaxCaptureEntries == nil {
		b.MaxCaptureEntries = max(b.MaxCaptureEntries, n)
	}
}

func (s *Settings) fillRemaining(entries int, size int64, flags map[string]bool, l limits) {
	b := &s.Scanner.Limits

	if entries > 0 {
		if !flags["per-target-entries"] && l.MaxEntries == nil {
			b.Capture.MaxEntries = entries
		}

		if l.MaxCaptureEntries == nil {
			b.MaxCaptureEntries = entries
		}
	}

	if size > 0 {
		if !flags["per-target-size"] && l.MaxTotalBytes == nil {
			b.Capture.MaxTotalBytes = size
		}

		if l.MaxCaptureBytes == nil {
			b.MaxCaptureBytes = size
		}

		if !flags["max-file-size"] && l.MaxFileBytes == nil {
			b.Capture.MaxFileBytes = min(size, b.Capture.MaxTotalBytes, b.Capture.MaxFileBytes)
		}
	}
}

// ExplicitFileSize distinguishes an operator override equal to the default.
func (s Settings) ExplicitFileSize() bool {
	return s.limitsSet != nil && s.limitsSet.MaxFileBytes != nil
}

// OptionSources describes the origin of the main inspection settings without
// exposing configuration paths, remote providers, credentials or flag values.
func (s Settings) OptionSources(flags map[string]bool) map[string]string {
	var l limits
	if s.limitsSet != nil {
		l = *s.limitsSet
	}

	sources := make(map[string]string)

	add := func(field, name string, configured, derived bool) {
		switch {
		case configured && (name == "max-files" || name == "max-entries" || name == "max-size"):
			sources[field] = "config"
		case flags[name]:
			sources[field] = "cli"
		case configured:
			sources[field] = "config"
		case derived:
			sources[field] = "derived"
		default:
			sources[field] = "default"
		}
	}
	for field, name := range map[string]string{"profile": "profile", "coverage": "coverage", "fail_on": "fail-on", "timeout": "timeout", "workers": "workers", "target_workers": "target-workers", "checks": "checks"} {
		add(field, name, s.configured[name], false)
	}

	if flags["profile"] && s.Scanner.Profile != scout.Custom && !flags["checks"] {
		sources["checks"] = "derived"
	}

	defaults := scout.DefaultOptions().Limits
	b := s.Scanner.Limits

	add("service_requests", "", l.MaxServiceRequests != nil, false)
	add("max_file_size", "max-file-size", l.MaxFileBytes != nil, b.Capture.MaxFileBytes != defaults.Capture.MaxFileBytes)
	add("per_target_files", "per-target-files", l.MaxFiles != nil, b.Capture.MaxFiles != defaults.Capture.MaxFiles)
	add("per_target_entries", "per-target-entries", l.MaxEntries != nil, b.Capture.MaxEntries != defaults.Capture.MaxEntries)
	add("per_target_size", "per-target-size", l.MaxTotalBytes != nil, b.Capture.MaxTotalBytes != defaults.Capture.MaxTotalBytes)
	add("max_size", "max-size", l.MaxCaptureBytes != nil && *l.MaxCaptureBytes == b.MaxCaptureBytes, b.MaxCaptureBytes != defaults.MaxCaptureBytes)
	add("max_files", "max-files", l.MaxCaptureFiles != nil && *l.MaxCaptureFiles == b.MaxCaptureFiles, b.MaxCaptureFiles != defaults.MaxCaptureFiles)
	add("max_entries", "max-entries", l.MaxCaptureEntries != nil && *l.MaxCaptureEntries == b.MaxCaptureEntries, b.MaxCaptureEntries != defaults.MaxCaptureEntries)

	return sources
}

func sharedBudget[T int | int64](value T, configured *T) T {
	if configured == nil {
		return value
	}

	if value == 0 {
		return *configured
	}

	return min(value, *configured)
}
