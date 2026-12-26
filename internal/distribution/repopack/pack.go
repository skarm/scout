// Package repopack verifies a pinned offline repository policy and indicator set.
package repopack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/distribution/attestation"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/report"
)

const MaxBytes = 2 << 20

const (
	packSchema      = "scout.repository-pack/v1"
	indicatorSHA256 = "sha256"
	indicatorDomain = "domain"
)

const (
	maxPublisherBytes   = 128
	maxIndicators       = 4096
	maxIndicatorIDBytes = 128
	maxCampaignBytes    = 128
	maxSourceBytes      = 512
	maxDomainBytes      = 253
	maxLabelBytes       = 63
)

type signed struct {
	Payload  []byte          `json:"payload"`
	Envelope json.RawMessage `json:"envelope"`
}

type Pack struct {
	Schema               string      `json:"schema"`
	Publisher            string      `json:"publisher"`
	RequiredChecks       []string    `json:"required_checks,omitempty"`
	AllowedSources       []string    `json:"allowed_sources,omitempty"`
	Exceptions           []Exception `json:"exceptions,omitempty"`
	Indicators           []Indicator `json:"indicators"`
	MaxAgeSeconds        int64       `json:"max_age_seconds,omitempty"`
	Version              int         `json:"version"`
	Published            int64       `json:"published"`
	Expires              int64       `json:"expires"`
	MaxCaptureBytes      int64       `json:"max_capture_bytes"`
	Revoked              bool        `json:"revoked"`
	RequireFull          bool        `json:"require_full"`
	RequireStandard      bool        `json:"require_standard"`
	RequireConservative  bool        `json:"require_conservative"`
	ReviewBelowThreshold bool        `json:"review_below_threshold"`
	BlockMatches         bool        `json:"block_matches"`
}

type Indicator struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Value      string `json:"value"`
	Source     string `json:"source"`
	Published  int64  `json:"published"`
	Expires    int64  `json:"expires"`
	Confidence string `json:"confidence"`
	Revoked    bool   `json:"revoked"`
	Campaign   string `json:"campaign,omitempty"`
}

type Pin struct {
	Publisher string
	Version   int
	SHA256    string
}

func decode(data []byte, v any) bool {
	if len(data) > MaxBytes || jsonconfig.ValidateSavedJSON(data) != nil {
		return false
	}

	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()

	return d.Decode(v) == nil
}

func Verify(ctx context.Context, data, key []byte, pin Pin, now time.Time) (Pack, error) {
	var (
		s signed
		p Pack
	)
	if pin.Publisher == "" || len(pin.Publisher) > maxPublisherBytes || pin.Version < 1 || !decode(data, &s) || artifact.Hash(s.Payload) != pin.SHA256 {
		return p, errors.New("invalid signed package or digest")
	}

	subject := packSchema + "/" + pin.Publisher + "/" + strconv.Itoa(pin.Version)

	result, err := attestation.Verify(ctx, key, s.Envelope, attestation.Artifact{Name: subject, SHA256: pin.SHA256})
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return Pack{}, err
	}

	if err != nil || !result.Verified {
		return Pack{}, errors.New("repository package signature or subject mismatch")
	}

	if !decode(s.Payload, &p) || p.Schema != packSchema || p.Publisher != pin.Publisher || p.Version != pin.Version || p.MaxCaptureBytes < 0 || p.Revoked || p.Published <= 0 || p.Published > now.Unix() || p.Expires <= now.Unix() || len(p.Indicators) > maxIndicators {
		return Pack{}, errors.New("expired, revoked or incompatible package")
	}

	if !p.validIndicators() || !p.validConstraints(now.Unix()) {
		return Pack{}, errors.New("invalid, duplicate or stale indicator")
	}

	return p, nil
}

func (p Pack) validIndicators() bool {
	seen := map[string]bool{}

	for _, v := range p.Indicators {
		if v.ID == "" || len(v.ID) > maxIndicatorIDBytes || len(v.Campaign) > maxCampaignBytes || v.Source == "" || len(v.Source) > maxSourceBytes || v.Published <= 0 || v.Published > p.Published || v.Expires < p.Expires || v.Revoked {
			return false
		}

		if v.Confidence != "low" && v.Confidence != "medium" && v.Confidence != "high" {
			return false
		}

		if !validValue(v) || seen["id:"+v.ID] || seen[v.Kind+":"+v.Value] {
			return false
		}

		seen["id:"+v.ID] = true
		seen[v.Kind+":"+v.Value] = true
	}

	return true
}

func validDigest(value string) bool {
	if len(value) != sha256.Size*2 || strings.ToLower(value) != value {
		return false
	}

	_, err := hex.DecodeString(value)

	return err == nil
}

func validValue(v Indicator) bool {
	if v.Kind == indicatorSHA256 {
		return validDigest(v.Value)
	}

	if v.Kind != indicatorDomain || len(v.Value) > maxDomainBytes || !strings.Contains(v.Value, ".") {
		return false
	}

	for label := range strings.SplitSeq(v.Value, ".") {
		if label == "" || len(label) > maxLabelBytes || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}

	return true
}

func (p Pack) Match(a *report.Analysis) {
	files, domains := map[string]string{}, map[string]string{}

	for _, v := range p.Indicators {
		if v.Kind == indicatorDomain {
			domains[artifact.Hash([]byte(v.Value))] = v.ID
		} else {
			files[v.Value] = v.ID
		}
	}

	r := a.Repository
	for _, f := range a.Artifact.Files {
		if id := files[f.SHA256]; id != "" {
			r.Matches = append(r.Matches, report.RepositoryMatch{ID: id, Kind: indicatorSHA256, Path: f.Path})
		}
	}

	for _, f := range r.Integrity {
		if id := files[f.SHA256]; id != "" && f.Status == report.RepositoryHashOnly {
			r.Matches = append(r.Matches, report.RepositoryMatch{ID: id, Kind: indicatorSHA256, Path: f.Path})
		}
	}

	nodes := map[string]string{}
	for _, c := range a.Components.Components {
		nodes[c.ID] = c.Path
	}

	for _, e := range r.Entries {
		if id := domains[e.DomainSHA256]; id != "" {
			r.Matches = append(r.Matches, report.RepositoryMatch{ID: id, Kind: indicatorDomain, Path: nodes[e.ID], ComponentID: e.ID})
		}
	}

	p.annotate(a)
}
