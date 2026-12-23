package scout

import (
	"errors"
	"fmt"
	"time"

	"github.com/skarm/scout/fetch"
	"github.com/skarm/scout/internal/capture/external"
	"github.com/skarm/scout/internal/signatures"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/osv"
	"github.com/skarm/scout/report"
	"github.com/skarm/scout/review"
	"github.com/skarm/scout/rulepack"
)

// Profile names an inspection preset. Use Custom to select checks explicitly.
type Profile string

const (
	// Standard selects all standard static checks and requires their backends to
	// be available.
	Standard Profile = "standard"
	// Review selects standard static checks and explicitly configured semantic
	// review.
	Review Profile = "review"
	// Custom selects the optional checks specified by Checks.
	Custom Profile = "custom"
)

type (
	// Checks selects optional static checks for the Custom profile. Built-in
	// checks remain enabled.
	Checks struct {
		// Patterns enables supplemental adapted pattern checks.
		Patterns bool
		// Python enables Python AST analysis.
		Python bool
		// YAML enables structural YAML parsing.
		YAML bool
		// TOML enables structural TOML parsing.
		TOML bool
		// YARA enables native YARA-X signatures.
		YARA bool
	}
	// Concurrency bounds simultaneous target scans and analyzer workers within a
	// run.
	Concurrency struct {
		// Targets limits simultaneous target scans within one operation.
		Targets int
		// Workers limits analyzer workers shared by the operation's targets.
		Workers int
	}
	// CaptureLimits bounds inventory traversal and captured bytes for each target.
	// All limits must be positive.
	CaptureLimits struct {
		// MaxEntries limits inventoried entries, including unread and rejected
		// entries.
		MaxEntries int
		// MaxFiles limits captured files per target.
		MaxFiles int
		// MaxFileBytes limits bytes captured from one file.
		MaxFileBytes int64
		// MaxTotalBytes limits captured bytes across one target's files.
		MaxTotalBytes int64
		// MaxArchiveBytes limits the source archive size in bytes.
		MaxArchiveBytes int64
		// MaxPathBytes limits inventory path length in bytes.
		MaxPathBytes int
		// MaxDepth limits inventory path depth.
		MaxDepth int
	}
)

// AnalysisLimits bounds analyzer work, matches and cooperative parser
// execution.
type AnalysisLimits struct {
	// MaxOperations limits analysis work across the run, divided among targets,
	// preparation tasks and checks.
	MaxOperations uint64
	// MaxMatchesPerRule limits retained matches per analyzer across one target's
	// files.
	MaxMatchesPerRule int
	// ParserTimeout sets the cooperative deadline for a parser operation.
	ParserTimeout time.Duration
}
type (
	// RetentionLimits bounds the findings retained across a run. Omitted findings
	// make the run incomplete.
	RetentionLimits struct {
		// MaxFindings bounds retained findings. Exceeding it leaves an explicit
		// completeness gap.
		MaxFindings int
	}
	// Limits combines per-target limits with aggregate budgets shared by all
	// targets in a run.
	Limits struct {
		// Capture bounds input capture separately for each target.
		Capture CaptureLimits
		// Extraction bounds extraction separately for each target; aggregate extracted
		// bytes are also limited by MaxExtractedBytes.
		Extraction report.ExtractionLimits
		// Analysis bounds analyzer work and cooperative parser execution.
		Analysis AnalysisLimits
		// Retention bounds findings retained across the whole run.
		Retention RetentionLimits
		// MaxCaptureBytes limits captured bytes across all targets in the run.
		MaxCaptureBytes int64
		// MaxExtractedBytes limits extracted bytes across all targets in the run.
		MaxExtractedBytes int64
		// MaxCaptureFiles limits captured files across all targets in the run.
		MaxCaptureFiles int
		// MaxCaptureEntries limits inventory entries across all targets in the run.
		MaxCaptureEntries int
		// MaxServiceRequests limits external traversal, advisory and review requests
		// across the run.
		MaxServiceRequests int
		// Timeout bounds the complete scan or comparison operation.
		Timeout time.Duration
	}
)

// SignatureOptions configures YARA-X rules and the per-input execution
// timeout.
type SignatureOptions struct {
	// ExtraRules contains additional trusted operator-supplied YARA source.
	ExtraRules []byte
	// Rulepack is a trusted versioned artifact, mutually exclusive with ExtraRules.
	// Nil selects no artifact; an explicitly empty artifact is invalid.
	Rulepack []byte
	// RulepackSHA256 optionally pins every byte of the selected artifact.
	RulepackSHA256 string
	// Timeout bounds signature execution for an input through the native backend's
	// timeout mechanism.
	Timeout time.Duration
}

// ReviewOptions connects a trusted operator-supplied provider to explicit
// semantic review settings.
type ReviewOptions struct {
	// Provider is trusted operator code that receives bounded review requests. It
	// is not sandboxed by the Provider interface.
	Provider review.Provider
	// Settings contains permissions and budgets for semantic review.
	Settings review.Options
}

// Options configures a Scanner. Start with DefaultOptions; the zero value is
// not a valid configuration.
type Options struct {
	// SnapshotAsOf evaluates operator-declared MCP snapshot validity at this instant.
	// A zero time leaves freshness unknown and never consults the system clock.
	SnapshotAsOf time.Time
	// Profile selects Standard, Review or Custom. The empty profile is invalid.
	Profile Profile
	// Checks must be non-nil for Custom and nil for Standard or Review.
	Checks *Checks
	// Limits sets per-target and aggregate operation budgets.
	Limits Limits
	// Concurrency sets target and analyzer worker limits.
	Concurrency Concurrency
	// Signatures configures the native signature engine and additional trusted
	// rules.
	Signatures SignatureOptions
	// Harness selects automatic or explicit host interpretation of plugin
	// declarations.
	Harness report.HarnessOptions
	// Download permits and configures remote acquisition when non-nil and enabled.
	// A Remote target can override Revision and ExpectedSHA256 individually.
	Download *fetch.Options
	// External configures explicit traversal of external references when non-nil.
	External *ExternalOptions
	// Vulnerabilities configures optional advisory lookup; nil performs no
	// advisory queries.
	Vulnerabilities *osv.Options
	// Review configures semantic review; it is required by the Review profile.
	Review *ReviewOptions
}

// ExternalOptions bounds explicitly permitted traversal of literal external
// references.
type ExternalOptions struct {
	// AllowedOrigins lists explicitly permitted origins for this operation.
	AllowedOrigins []string
	// MaxDepth limits reference hops from the original target.
	MaxDepth int
	// MaxRequests limits attempted external downloads.
	MaxRequests int
	// MaxBytes bounds bytes acquired during external-reference traversal.
	MaxBytes int64
}

// CompareOptions bounds retained update changes independently of the limits
// for either scan.
type CompareOptions struct {
	// MaxChanges bounds retained comparison changes. Omitted changes leave the
	// comparison incomplete.
	MaxChanges int
	// IncludeCapabilities compares selected static capabilities at original source locations.
	IncludeCapabilities bool
}

const (
	defaultConcurrentTargets  = 1
	defaultAnalysisWorkers    = 4
	defaultExternalDepth      = 2
	defaultExternalRequests   = 16
	defaultExternalBytes      = 4 << 20
	defaultAnalysisOperations = 16 << 20
	defaultMatchesPerRule     = 1024

	defaultServiceRequests = 64
	defaultScanTimeout     = 2 * time.Minute

	maxConcurrency = 32
	// MaxScanTimeout is the maximum supported scan deadline.
	MaxScanTimeout        = 10 * time.Minute
	maxAnalysisOperations = 1 << 40
	maxMatchesPerRule     = 100000
	maxRunCaptureBytes    = 256 << 20
	maxRunExtractedBytes  = 256 << 20
	maxRunServiceRequests = 256
)

// MaxScanTargets bounds the number of inputs accepted in one scan run.
const MaxScanTargets = 32

// DefaultExternalOptions returns traversal limits and the default permitted
// origins. Applying these options still requires explicit download permission.
func DefaultExternalOptions() ExternalOptions {
	return ExternalOptions{
		AllowedOrigins: []string{"https://raw.githubusercontent.com", "https://github.com"},
		MaxDepth:       defaultExternalDepth,
		MaxRequests:    defaultExternalRequests,
		MaxBytes:       defaultExternalBytes,
	}
}

// DefaultOptions returns a complete Standard configuration with bounded
// resources and optional network services disabled.
func DefaultOptions() Options {
	c := report.DefaultCaptureLimits()
	e := report.DefaultExtractionLimits()

	return Options{
		Profile:     Standard,
		Concurrency: Concurrency{Targets: defaultConcurrentTargets, Workers: defaultAnalysisWorkers},
		Harness:     report.HarnessOptions{Host: report.HostAuto},
		Signatures:  SignatureOptions{Timeout: signatures.DefaultTimeout},
		Limits: Limits{
			Capture: CaptureLimits{
				MaxEntries:      c.MaxEntries,
				MaxFiles:        c.MaxFiles,
				MaxFileBytes:    c.MaxFileBytes,
				MaxTotalBytes:   c.MaxTotalBytes,
				MaxArchiveBytes: c.MaxArchiveBytes,
				MaxPathBytes:    c.MaxPathBytes,
				MaxDepth:        c.MaxDepth,
			},
			Extraction: e,
			Analysis: AnalysisLimits{
				MaxOperations:     defaultAnalysisOperations,
				MaxMatchesPerRule: defaultMatchesPerRule,
				ParserTimeout:     frontend.DefaultOptions().Timeout,
			},
			Retention:          RetentionLimits{MaxFindings: c.MaxFindings},
			MaxCaptureBytes:    c.MaxTotalBytes,
			MaxExtractedBytes:  e.MaxTotalBytes,
			MaxCaptureFiles:    c.MaxFiles,
			MaxCaptureEntries:  c.MaxEntries,
			MaxServiceRequests: defaultServiceRequests,
			Timeout:            defaultScanTimeout,
		},
	}
}

// DefaultCompareOptions returns the standard ceiling for retained comparison
// changes.
func DefaultCompareOptions() CompareOptions {
	return CompareOptions{MaxChanges: report.DefaultUpdateOptions().MaxChanges}
}

func (o ExternalOptions) internal() external.Options {
	return external.Options{
		AllowedOrigins: o.AllowedOrigins,
		MaxDepth:       o.MaxDepth,
		MaxRequests:    o.MaxRequests,
		MaxBytes:       o.MaxBytes,
	}
}

func (o Options) selection() (Checks, error) {
	switch o.Profile {
	case Standard, Review:
		if o.Checks != nil {
			return Checks{}, errors.New("named profiles cannot be overridden; select custom explicitly")
		}

		return Checks{Patterns: true, Python: true, YAML: true, TOML: true, YARA: true}, nil
	case Custom:
		if o.Checks == nil {
			return Checks{}, errors.New("custom profile requires explicit checks")
		}

		return *o.Checks, nil
	default:
		return Checks{}, errors.New("unknown inspection profile")
	}
}

func (o Options) captureLimits() report.CaptureLimits {
	c := o.Limits.Capture
	// A smaller target budget also bounds a file when the default is retained.
	if c.MaxFileBytes == report.DefaultCaptureLimits().MaxFileBytes {
		c.MaxFileBytes = min(c.MaxFileBytes, c.MaxTotalBytes)
	}

	return report.CaptureLimits{
		MaxEntries:      c.MaxEntries,
		MaxFiles:        c.MaxFiles,
		MaxFileBytes:    c.MaxFileBytes,
		MaxTotalBytes:   c.MaxTotalBytes,
		MaxArchiveBytes: c.MaxArchiveBytes,
		MaxPathBytes:    c.MaxPathBytes,
		MaxDepth:        c.MaxDepth,
		MaxFindings:     o.Limits.Retention.MaxFindings,
	}
}

func (o Options) parserOptions(c Checks) frontend.Options {
	return frontend.Options{Python: c.Python, YAML: c.YAML, TOML: c.TOML, Timeout: o.Limits.Analysis.ParserTimeout}
}

func (o Options) signatureOptions(c Checks) (signatures.Options, error) {
	s := signatures.DefaultOptions()
	s.Enabled = c.YARA

	if o.Signatures.Rulepack != nil {
		if len(o.Signatures.ExtraRules) > 0 {
			return s, errors.New("rulepack and unversioned extra rules are mutually exclusive")
		}

		selection, err := rulepack.Parse(o.Signatures.Rulepack, o.Signatures.RulepackSHA256)
		if err != nil {
			return s, err
		}

		s.ExtraRules = selection.Rules
		s.Rulepack = &selection.Identity
	} else {
		if o.Signatures.RulepackSHA256 != "" {
			return s, errors.New("rulepack SHA-256 requires a rulepack artifact")
		}

		s.ExtraRules = append([]byte(nil), o.Signatures.ExtraRules...)
	}

	s.Timeout = o.Signatures.Timeout
	s.MaxFiles = o.Limits.Capture.MaxFiles
	s.MaxFileBytes = int(min(o.Limits.Capture.MaxFileBytes, signatures.MaxFileBytes))
	s.MaxTotalBytes = int(max(int64(s.MaxFileBytes), o.Limits.MaxCaptureBytes))

	return s, nil
}

// Validate checks the selected profile, budgets and service options without
// opening backends. New also checks availability in the current build.
func (o Options) Validate() error {
	checks, err := o.selection()
	if err != nil {
		return err
	}

	return o.validate(checks)
}

func (o Options) validate(c Checks) error {
	if err := o.validatePipeline(c); err != nil {
		return err
	}

	if err := o.Concurrency.validate(); err != nil {
		return err
	}

	if err := o.Limits.validateAnalysisBudget(); err != nil {
		return err
	}

	if err := o.Limits.validateAggregateBudget(); err != nil {
		return err
	}

	return o.validateServices()
}

func (o Options) validatePipeline(c Checks) error {
	if err := o.captureLimits().Validate(); err != nil {
		return err
	}

	if err := o.Limits.Extraction.Validate(); err != nil {
		return err
	}

	if err := o.parserOptions(c).Validate(); err != nil {
		return err
	}

	signatureOptions, err := o.signatureOptions(c)
	if err != nil {
		return err
	}

	if err := signatureOptions.Validate(); err != nil {
		return err
	}

	return o.Harness.Validate()
}

func (o Options) validateServices() error {
	if o.External != nil {
		if o.Download == nil || !o.Download.Enabled {
			return errors.New("external traversal requires download permission")
		}

		if err := o.External.internal().Validate(o.Download.AllowLoopback); err != nil {
			return err
		}
	}

	if o.Download != nil {
		if err := o.Download.Validate(); err != nil {
			return err
		}
	}

	if o.Vulnerabilities != nil {
		if !o.Vulnerabilities.Enabled {
			return errors.New("configured vulnerability service must be enabled")
		}

		if err := o.Vulnerabilities.Validate(); err != nil {
			return err
		}
	}

	return o.validateReview()
}

func (o Options) validateReview() error {
	if o.Profile == Review && o.Review == nil {
		return errors.New("review profile requires an explicit provider and source-upload consent")
	}

	if o.Review == nil {
		return nil
	}

	if !o.Review.Settings.Enabled {
		return errors.New("configured review service must be enabled")
	}

	if err := o.Review.Settings.Validate(); err != nil {
		return err
	}

	if o.Review.Provider == nil {
		return errors.New("review provider is required")
	}

	return nil
}

func (c Concurrency) validate() error {
	if c.Targets < 1 || c.Targets > maxConcurrency || c.Workers < 1 || c.Workers > maxConcurrency {
		return fmt.Errorf("concurrency must be in 1..%d", maxConcurrency)
	}

	return nil
}

func (l Limits) validateAnalysisBudget() error {
	if l.Timeout <= 0 || l.Timeout > MaxScanTimeout ||
		l.Analysis.MaxOperations < 1 || l.Analysis.MaxOperations > maxAnalysisOperations ||
		l.Analysis.MaxMatchesPerRule < 1 || l.Analysis.MaxMatchesPerRule > maxMatchesPerRule {
		return errors.New("invalid analysis budget")
	}

	return nil
}

func (l Limits) validateAggregateBudget() error {
	if l.MaxCaptureBytes < 1 || l.MaxCaptureBytes > maxRunCaptureBytes || l.MaxExtractedBytes < 1 || l.MaxExtractedBytes > maxRunExtractedBytes {
		return errors.New("invalid aggregate budget")
	}

	return l.validateAggregateCounts()
}

func (l Limits) validateAggregateCounts() error {
	if l.MaxCaptureFiles < 1 || l.MaxCaptureFiles > report.MaxArtifactEntries ||
		l.MaxCaptureEntries < l.MaxCaptureFiles || l.MaxCaptureEntries > report.MaxArtifactEntries ||
		l.MaxServiceRequests < 1 || l.MaxServiceRequests > maxRunServiceRequests {
		return errors.New("invalid aggregate budget")
	}

	return nil
}
