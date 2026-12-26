package evaluation

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
)

const (
	maxEvaluationJSONDepth = 8
)

// The typed decoder rejects fields in the wrong location. This first pass also
// rejects duplicate keys and Go's case-insensitive field aliases.
func validateJSON(data []byte) error {
	return validateJSONFields(data, []string{"schema_version", "kind", "cases", "sources", "id", "category", "label", "path", "content", "expected_rules", "files", "source_id", "split", "executable", "origin", "revision", "license", "label_review"}, true)
}

func validateJSONFields(data []byte, fields []string, requireContent bool) error {
	if !utf8.Valid(data) {
		return errors.New("invalid corpus UTF-8")
	}

	d := &corpusDecoder{Decoder: json.NewDecoder(bytes.NewReader(data)), data: data}
	d.UseNumber()

	if err := jsonValue(d, 0, "", fields, requireContent); err != nil {
		return err
	}

	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing corpus data")
	}

	return nil
}

type corpusDecoder struct {
	*json.Decoder
	data []byte
}

func (d *corpusDecoder) Token() (json.Token, error) {
	start := d.InputOffset()
	token, err := d.Decoder.Token()
	// encoding/json replaces unpaired surrogates with U+FFFD. Check the
	// original token to distinguish them from intentional replacement runes.
	if value, ok := token.(string); ok && strings.ContainsRune(value, utf8.RuneError) {
		raw := bytes.TrimLeft(d.data[start:d.InputOffset()], " \t\r\n,:")
		if !jsonconfig.ValidStringUnicode(string(raw)) {
			return nil, errors.New("invalid corpus Unicode escape")
		}
	}

	return token, err
}

func jsonValue(d *corpusDecoder, depth int, field string, fields []string, requireContent bool) error {
	if depth > maxEvaluationJSONDepth {
		return errors.New("corpus nesting exceeds limit")
	}

	token, err := d.Token()
	if err != nil {
		return errors.New("invalid corpus JSON")
	}

	if token == nil && !slices.Contains([]string{"expected_rules", "files", "sources"}, field) {
		return errors.New("null corpus value is not allowed")
	}

	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}

	seen := map[string]bool{}
	packageFile := delim == '{' && field == "files"

	for d.More() {
		if delim == '{' {
			key, err := d.Token()
			if err != nil {
				return errors.New("invalid corpus object")
			}

			name, ok := key.(string)
			if !ok || seen[name] || !slices.Contains(fields, name) {
				return errors.New("unknown or duplicate corpus field")
			}

			seen[name] = true
			field = name
		}

		if err := jsonValue(d, depth+1, field, fields, requireContent); err != nil {
			return err
		}
	}

	if packageFile && (!seen["path"] || requireContent && !seen["content"]) {
		return errors.New("package files require explicit path and content")
	}

	_, err = d.Token()

	return err
}
