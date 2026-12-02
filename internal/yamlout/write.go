// Package yamlout renders JSON-shaped reports as YAML.
package yamlout

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"go.yaml.in/yaml/v4"
)

// Write serializes a value using its JSON field names and omission rules.
func Write(w io.Writer, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}

	return WriteJSON(w, data)
}

// WriteJSON converts an already rendered JSON report to block-style YAML.
func WriteJSON(w io.Writer, data []byte) error {
	if w == nil {
		return errors.New("nil report writer")
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()

	document, err := readNode(decoder)
	if err != nil {
		return err
	}

	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("YAML export requires one JSON value")
	}

	encoded, err := yaml.Dump(document, yaml.WithIndent(2), yaml.WithLineWidth(-1))
	if err != nil {
		return err
	}

	n, err := w.Write(encoded)
	if err == nil && n != len(encoded) {
		return io.ErrShortWrite
	}

	return err
}

// Decode with JSON's string and number rules before handing nodes to YAML.
// YAML line folding and its narrower raw character set can change valid JSON.
func readNode(decoder *json.Decoder) (*yaml.Node, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}

	node := &yaml.Node{Kind: yaml.ScalarNode}

	switch token := token.(type) {
	case json.Delim:
		return readCollection(decoder, token)
	case string:
		node.Tag, node.Value, node.Style = "!!str", token, yaml.DoubleQuotedStyle
	case json.Number:
		node.Tag, node.Value = "!!int", token.String()
		if strings.ContainsAny(node.Value, ".eE") {
			node.Tag = "!!float"
		}
	case bool:
		node.Tag, node.Value = "!!bool", "false"
		if token {
			node.Value = "true"
		}
	case nil:
		node.Tag, node.Value = "!!null", "null"
	}

	return node, nil
}

func readCollection(decoder *json.Decoder, delim json.Delim) (*yaml.Node, error) {
	node := &yaml.Node{Kind: yaml.SequenceNode}

	switch delim {
	case '{':
		node.Kind = yaml.MappingNode
	case '[':
	default:
		return nil, errors.New("unexpected JSON delimiter")
	}

	for decoder.More() {
		child, err := readNode(decoder)
		if err != nil {
			return nil, err
		}

		if node.Kind == yaml.MappingNode && len(node.Content)%2 == 0 {
			// YAML 1.1 readers also interpret these plain keys as booleans.
			switch strings.ToLower(child.Value) {
			case "y", "yes", "n", "no", "on", "off":
			default:
				child.Style = 0
			}
		}

		node.Content = append(node.Content, child)
	}

	_, err := decoder.Token()

	return node, err
}
