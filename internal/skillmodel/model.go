// Package skillmodel shares the exact feature transform between offline training
// and local scoring. No path, source name, label or scanner output is a feature.
package skillmodel

import (
	"errors"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Dimensions is the number of hashed feature buckets.
const Dimensions = 1 << 17

// Model is the little-endian v1 file layout. Quantize before setting Cutoff.
type Model struct {
	// IDF stores the inverse document frequencies, zero for discarded buckets.
	IDF [Dimensions]float32
	// Weight contains the learned coefficient per bucket.
	Weight [Dimensions]float32
	// Bias is the unregularized logistic intercept.
	Bias float64
	// Cutoff is the largest score that does not trigger review.
	Cutoff float64
}

// Term holds a nonzero coordinate in a normalized feature vector.
type Term struct {
	// Index is the zero-based bucket number.
	Index int
	// Value is the normalized TF-IDF coordinate.
	Value float64
}

func bucket(x uint64) int {
	// Final mixing keeps short words from clustering in the same buckets.
	x = (x ^ (x >> 33)) * 0xff51afd7ed558ccd
	x = (x ^ (x >> 33)) * 0xc4ceb9fe1a85ec53

	return int((x ^ (x >> 33)) & (Dimensions - 1))
}

// Counts hashes lowercased words and adjacent pairs into a fixed vocabulary.
// Stream even long tokens without retaining their text.
func Counts(text string) map[int]int {
	const offset uint64 = 14695981039346656037

	const prime uint64 = 1099511628211

	counts := make(map[int]int)

	var previous uint64

	word := offset
	active := false
	flush := func() {
		if !active {
			return
		}

		counts[bucket(word)]++
		if previous != 0 {
			pair := (previous^word)*prime + previous
			counts[bucket(pair)]++
		}

		previous, word, active = word, offset, false
	}

	for _, r := range text {
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			lower := unicode.ToLower(r)
			if lower >= 0 {
				word = (word ^ uint64(lower)) * prime
			}

			active = true
		} else {
			flush()
		}
	}

	flush()

	return counts
}

// Vector uses sorted indices for reproducible floating-point reductions.
func (m *Model) Vector(counts map[int]int) []Term {
	terms := make([]Term, 0, len(counts))
	for i, n := range counts {
		if idf := m.IDF[i]; idf > 0 {
			terms = append(terms, Term{i, (1 + math.Log(float64(n))) * float64(idf)})
		}
	}

	slices.SortFunc(terms, func(a, b Term) int { return a.Index - b.Index })

	var norm float64
	for _, t := range terms {
		norm += t.Value * t.Value
	}

	norm = math.Sqrt(norm)
	for i := range terms {
		terms[i].Value /= norm
	}

	return terms
}

// Score is a ranking signal, not a calibrated probability.
func (m *Model) Score(terms []Term) float64 {
	z := m.Bias
	for _, t := range terms {
		z += float64(m.Weight[t.Index]) * t.Value
	}

	return 1 / (1 + math.Exp(-z))
}

// Predict uses identical input checks in offline calibration and serving.
// Invalid or unrepresented documents have no score.
func (m *Model) Predict(text string) (float64, error) {
	if !utf8.ValidString(text) || strings.IndexByte(text, 0) >= 0 {
		return 0, errors.New("expected UTF-8 skill text")
	}

	terms := m.Vector(Counts(text))
	if len(terms) == 0 {
		return 0, errors.New("no usable local classifier features")
	}

	return m.Score(terms), nil
}
