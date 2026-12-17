package evaluation

import (
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"unicode"

	"github.com/skarm/scout/internal/artifactpath"
	"github.com/skarm/scout/report"
)

const (
	singleFileSchema = 1
	packageSchema    = 2
)

const (
	corpusAuthoredRegression  = "authored_regression_not_holdout"
	corpusIndependentLabelled = "independent_labelled_corpus"
	corpusExternalUnreviewed  = "external_unreviewed_corpus"
	corpusExternalLabelled    = "external_labelled_corpus"
)

const (
	maxEvaluationCases        = 4096
	maxEvaluationSources      = 4096
	maxCaseFiles              = 1024
	maxCasePathBytes          = 1024
	maxCasePathComponentBytes = 255
)

const (
	MaxPackageDepth   = 32
	MaxPackageEntries = 8192
)

const (
	labelSignal         = "signal"
	labelBenign         = "benign"
	labelAmbiguous      = "ambiguous"
	labelKnownStaticGap = "known_static_gap"
)

const (
	splitTrain   = "train"
	splitTune    = "tune"
	splitHoldout = "holdout"
)

const (
	maxSourceIDBytes          = 128
	maxSourceOriginBytes      = 2048
	maxSourceRevisionBytes    = 256
	maxSourceLicenseBytes     = 256
	maxSourceLabelReviewBytes = 2048
	maxCaseIDBytes            = 128
	maxCategoryBytes          = 128
)

func (c Corpus) validate() error {
	if !slices.Contains([]int{singleFileSchema, packageSchema}, c.SchemaVersion) || !slices.Contains([]string{corpusAuthoredRegression, corpusIndependentLabelled, corpusExternalUnreviewed, corpusExternalLabelled}, c.Kind) || len(c.Cases) == 0 || len(c.Cases) > maxEvaluationCases {
		return errors.New("invalid corpus identity or case count")
	}

	if c.SchemaVersion == singleFileSchema && len(c.Sources) != 0 {
		return errors.New("source metadata requires corpus schema 2")
	}

	if err := c.validateSources(); err != nil {
		return err
	}

	ids := map[string]bool{}
	sources := map[string]string{}
	contents := map[[sha256.Size]byte]string{}

	for _, value := range c.Cases {
		if c.Kind == corpusExternalUnreviewed && (c.SchemaVersion != packageSchema || value.Label != labelAmbiguous) {
			return errors.New("unreviewed external cases require schema 2 and ambiguous labels")
		}

		if ids[value.ID] {
			return errors.New("invalid or duplicate case")
		}

		if err := value.validate(c.SchemaVersion); err != nil {
			return err
		}

		ids[value.ID] = true
		if c.SchemaVersion == packageSchema {
			if err := value.validateIsolation(c.Sources, sources, contents); err != nil {
				return err
			}
		}
	}

	return nil
}

func (c Corpus) validateSources() error {
	if len(c.Sources) > maxEvaluationSources || c.SchemaVersion == packageSchema && len(c.Sources) == 0 {
		return errors.New("schema 2 requires bounded source provenance")
	}

	ids := map[string]bool{}
	for _, source := range c.Sources {
		if !boundedText(source.ID, maxSourceIDBytes) || ids[source.ID] || !boundedText(source.Origin, maxSourceOriginBytes) || !boundedText(source.Revision, maxSourceRevisionBytes) || !boundedText(source.License, maxSourceLicenseBytes) || !boundedText(source.LabelReview, maxSourceLabelReviewBytes) {
			return errors.New("invalid or duplicate source provenance")
		}

		ids[source.ID] = true
	}

	return nil
}

func (c Case) validate(version int) error {
	if !boundedText(c.ID, maxCaseIDBytes) || !boundedText(c.Category, maxCategoryBytes) {
		return errors.New("invalid case identity")
	}

	if !slices.Contains([]string{labelSignal, labelBenign, labelAmbiguous, labelKnownStaticGap}, c.Label) {
		return errors.New("invalid case label")
	}

	if version == singleFileSchema {
		// Reader names can contain Unicode. Only the hard depth limit applies
		// here, since individual scanners may select different capture limits.
		if artifactpath.Validate(c.Path, maxCasePathBytes, report.MaxArtifactPathDepth) != nil || len(c.Files) != 0 || c.SourceID != "" || c.Split != "" {
			return errors.New("schema 1 requires one reader file without split metadata")
		}

		return nil
	}

	if c.Path != "" || c.Content != "" || len(c.Files) == 0 || len(c.Files) > maxCaseFiles || !boundedText(c.SourceID, maxSourceIDBytes) || !validSplit(c.Split) {
		return errors.New("schema 2 requires package files, source_id and train/tune/holdout split")
	}

	return validateFiles(c.Files)
}

func validSplit(split string) bool {
	return slices.Contains([]string{splitTrain, splitTune, splitHoldout}, split)
}

func boundedText(text string, limit int) bool {
	return text != "" && text == strings.TrimSpace(text) && len(text) <= limit && !strings.ContainsFunc(text, unicode.IsControl)
}

// Keep the same file namespace on Unix and Windows, including reserved device
// names, alternate streams and case-insensitive directory aliases.
func portablePath(name string) bool {
	if artifactpath.Validate(name, maxCasePathBytes, MaxPackageDepth) != nil || strings.ContainsFunc(name, func(r rune) bool { return r < 32 || r > 126 }) {
		return false
	}

	for part := range strings.SplitSeq(name, "/") {
		if len(part) > maxCasePathComponentBytes {
			return false
		}
	}

	return true
}

func validateFiles(files []File) error {
	namespace := artifactpath.Namespace{MaxNodes: MaxPackageEntries}

	for _, file := range files {
		if !portablePath(file.Path) {
			return errors.New("invalid package file path")
		}

		if err := namespace.Add(file.Path, false); err != nil {
			return errors.New("invalid or over-budget package namespace")
		}
	}

	return nil
}

func (c Case) validateIsolation(provenance []Source, sources map[string]string, contents map[[sha256.Size]byte]string) error {
	i := slices.IndexFunc(provenance, func(source Source) bool { return source.ID == c.SourceID })
	if i < 0 {
		return errors.New("case references unknown source")
	}

	for _, key := range []string{"id:" + c.SourceID, "origin:" + provenance[i].Origin} {
		if split, ok := sources[key]; ok && split != c.Split {
			return errors.New("source group overlaps corpus splits")
		}

		sources[key] = c.Split
	}

	for _, file := range c.Files {
		if file.Content == "" {
			continue // Empty placeholders do not identify a source.
		}

		hash := sha256.Sum256([]byte(file.Content))
		if split, ok := contents[hash]; ok && split != c.Split {
			return errors.New("identical file content overlaps corpus splits")
		}

		contents[hash] = c.Split
	}

	return nil
}
