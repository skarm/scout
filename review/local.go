package review

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/skarm/scout/internal/skillmodel"
)

// LocalClassification describes a text-only screen. Neither status is an admission decision.
type LocalClassification struct {
	// Schema identifies the result format and version.
	Schema string `json:"schema"`
	// SourceSHA256 is the hexadecimal digest of the complete original input.
	SourceSHA256 string `json:"source_sha256"`
	// ModelSHA256 identifies the embedded weights and threshold.
	ModelSHA256 string `json:"model_sha256"`
	// Bytes is the length of the original UTF-8 document in bytes.
	Bytes int `json:"bytes"`
	// Score is an uncalibrated ranking signal in [0, 1].
	Score float64 `json:"score"`
	// Cutoff is the strict upper bound for an unflagged result.
	Cutoff float64 `json:"cutoff"`
	// Status is review above the cutoff and unflagged otherwise.
	Status string `json:"status"`
}

//go:embed skill-v1.bin
var localWeights []byte

const localDigest = "8fa867ebd5fc8370d674fac90896e5215c1754559986c0354d56c147183faff3"

//nolint:gochecknoglobals // Decode the immutable embedded weights only once on first local use.
var loadLocal = sync.OnceValues(func() (*skillmodel.Model, error) {
	if fmt.Sprintf("%x", sha256.Sum256(localWeights)) != localDigest {
		return nil, errors.New("invalid local model digest")
	}

	m := new(skillmodel.Model)
	if err := binary.Read(bytes.NewReader(localWeights), binary.LittleEndian, m); err != nil {
		return nil, err
	}

	return m, nil
})

// ClassifyLocalSkill evaluates the full UTF-8 input offline. A document without
// usable features is an error, never a negative prediction.
func ClassifyLocalSkill(text string) (LocalClassification, error) {
	m, err := loadLocal()
	if err != nil {
		return LocalClassification{}, err
	}

	score, err := m.Predict(text)
	if err != nil {
		return LocalClassification{}, err
	}

	res := LocalClassification{
		Schema:       "scout.local-classification/v1",
		SourceSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(text))),
		ModelSHA256:  localDigest,
		Bytes:        len(text),
		Score:        score,
		Cutoff:       m.Cutoff,
		Status:       "unflagged",
	}
	if res.Score > m.Cutoff {
		res.Status = "review"
	}

	return res, nil
}
