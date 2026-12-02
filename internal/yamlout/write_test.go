package yamlout_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"go.yaml.in/yaml/v4"

	"github.com/skarm/scout/internal/yamlout"
)

func TestWritePreservesJSONTypes(t *testing.T) {
	const source = `{"tags":{"<<":"not a merge","2026-12-03":"date key","true":"boolean key","null":"null key"},"values":["true","yes","2026-12-03","\u001b[31m","\n---\n",null,18446744073709551615,1e-10],"empty":[]}`
	var out bytes.Buffer
	if err := yamlout.Write(&out, json.RawMessage(source)); err != nil {
		t.Fatal(err)
	}

	if !bytes.HasPrefix(out.Bytes(), []byte("tags:\n")) || bytes.Contains(out.Bytes(), []byte{0x1b}) {
		t.Fatalf("expected block YAML with escaped controls: %q", out.String())
	}

	var fields map[string]any
	if err := yaml.Load(out.Bytes(), &fields); err != nil {
		t.Fatal(err)
	}

	actual, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}

	const want = `{"empty":[],"tags":{"2026-12-03":"date key","\u003c\u003c":"not a merge","null":"null key","true":"boolean key"},"values":["true","yes","2026-12-03","\u001b[31m","\n---\n",null,18446744073709551615,1e-10]}`
	if string(actual) != want {
		t.Fatalf("YAML round trip changed the JSON data: %s", actual)
	}
}

func TestWritePreservesJSONUnicode(t *testing.T) {
	tests := []string{"north\u0085south", "before\u007f\u009fafter", "left\uffferight", "a\u2028b\u2029c", "emoji 🛰"}
	for _, value := range tests {
		t.Run(value, func(t *testing.T) {
			original := map[string]string{value: value}
			var out bytes.Buffer
			if err := yamlout.Write(&out, original); err != nil {
				t.Fatal(err)
			}

			var result map[string]string
			if err := yaml.Load(out.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if len(result) != 1 || result[value] != value {
				t.Fatalf("YAML changed %q to %q", value, result)
			}
		})
	}
}

func TestWriteJSONAcceptsEscapedSupplementaryCharacters(t *testing.T) {
	var out bytes.Buffer
	if err := yamlout.WriteJSON(&out, []byte(`{"yes":"\ud83d\udef0"}`)); err != nil {
		t.Fatal(err)
	}

	var result map[string]string
	if err := yaml.Load(out.Bytes(), &result); err != nil || result["yes"] != "🛰" {
		t.Fatalf("escaped value was lost: %q, %v", out.String(), err)
	}
	if !bytes.HasPrefix(out.Bytes(), []byte(`"yes": `)) {
		t.Fatalf("key needs quoting for YAML 1.1 readers: %q", out.String())
	}
}

func TestWriteJSONRejectsInvalidInputBeforeWriting(t *testing.T) {
	for _, input := range []string{"name: value", `{"missing":}`, `{} {}`} {
		var out bytes.Buffer
		if err := yamlout.WriteJSON(&out, []byte(input)); err == nil || out.Len() != 0 {
			t.Fatalf("invalid JSON %q produced output %q or no error", input, out.String())
		}
	}
}
