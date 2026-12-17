package jsonconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/skarm/scout/internal/textmatch"
)

const (
	maxSavedJSONNodes = 4_000_000
	// Full reports include per-file analyzer outcomes, over four million
	// JSON values for 10,000 small files with the standard profile.
	maxRepositoryReportNodes = 8_000_000
	maxSavedJSONDepth        = 64
)

// ValidateSavedJSON rejects ambiguous object keys and enforces structural
// limits before decoding saved data with encoding/json's field matching.
// The caller supplies the byte limit and the destination schema.
func ValidateSavedJSON(data []byte) error {
	return validateSavedJSON(data, maxSavedJSONNodes)
}

// ValidateRepositoryReportJSON checks a byte-bounded repository report before
// strict schema decoding. State, receipts and other saved data use ValidateSavedJSON.
func ValidateRepositoryReportJSON(data []byte) error {
	return validateSavedJSON(data, maxRepositoryReportNodes)
}

func validateSavedJSON(data []byte, maxNodes int) error {
	if !json.Valid(data) {
		// Unmarshal reports the syntax error without copying an otherwise
		// valid leading value out of a malformed input.
		var raw json.RawMessage
		return fmt.Errorf("invalid or trailing saved JSON: %w", json.Unmarshal(data, &raw))
	}

	reader := savedJSON{data: data, maxNodes: maxNodes}

	return reader.value(0)
}

type savedJSON struct {
	data                []byte
	at, nodes, maxNodes int
}

func (r *savedJSON) value(depth int) error {
	r.nodes++
	if r.nodes > r.maxNodes || depth > maxSavedJSONDepth {
		return errors.New("saved JSON structural limit")
	}

	r.skipSpace()

	switch r.data[r.at] {
	case '{':
		return r.collection(depth, '}')
	case '[':
		return r.collection(depth, ']')
	case '"':
		end, _ := savedJSONStringEnd(r.data, r.at+1)
		r.at = end + 1
	default:
		// In validated JSON this is a number, true, false or null.
		for r.at < len(r.data) {
			b := r.data[r.at]
			if savedJSONSpace(b) || b == ',' || b == '}' || b == ']' {
				break
			}

			r.at++
		}
	}

	return nil
}

func (r *savedJSON) collection(depth int, closeByte byte) error {
	r.at++
	r.skipSpace()

	keys := make(map[string]struct{})

	for r.data[r.at] != closeByte {
		if closeByte == '}' {
			start := r.at

			end, escaped := savedJSONStringEnd(r.data, start+1)

			name, err := savedJSONKey(r.data[start:end+1], escaped)
			if err != nil {
				return err
			}

			if _, exists := keys[name]; exists {
				return errors.New("duplicate saved JSON key")
			}

			keys[name] = struct{}{}
			r.at = end + 1
			r.skipSpace()
			r.at++ // colon
		}

		if err := r.value(depth + 1); err != nil {
			return err
		}

		r.skipSpace()

		if r.data[r.at] == ',' {
			r.at++
			r.skipSpace()
		}
	}

	r.at++

	return nil
}

func (r *savedJSON) skipSpace() {
	for r.at < len(r.data) && savedJSONSpace(r.data[r.at]) {
		r.at++
	}
}

func savedJSONSpace(b byte) bool { return b == ' ' || b == '\t' || b == '\r' || b == '\n' }

// The syntax check guarantees an unescaped closing quote.
func savedJSONStringEnd(data []byte, at int) (end int, escaped bool) {
	for {
		at += bytes.IndexAny(data[at:], `"\`)
		if data[at] == '"' {
			return at, escaped
		}

		at += 2
		escaped = true
	}
}

func savedJSONKey(raw []byte, escaped bool) (string, error) {
	content := raw[1 : len(raw)-1]
	if !escaped {
		name := string(content)
		if folded, ok := textmatch.FoldASCII(name); ok {
			return folded, nil
		}

		if utf8.ValidString(name) {
			return strings.Map(foldSavedJSONRune, name), nil
		}
	}

	var name string
	if err := json.Unmarshal(raw, &name); err != nil {
		return "", err
	}

	return strings.Map(foldSavedJSONRune, name), nil
}

// Match the JSON decoder's case-insensitive field matching, including Unicode
// fold sets with more than one lowercase rune. Keep ASCII keys lowercase.
func foldSavedJSONRune(r rune) rune {
	if r >= utf8.RuneSelf {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				r = next
				break
			}

			r = next
		}
	}

	if r >= 'A' && r <= 'Z' {
		return r + ('a' - 'A')
	}

	return r
}
