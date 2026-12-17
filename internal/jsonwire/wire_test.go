package jsonwire_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/jsonwire"
)

func TestWireCompatibility(t *testing.T) {
	var scratch bytes.Buffer
	scratch.WriteString("discard")

	for _, value := range []any{
		nil, []string(nil),
		[]string{},
		map[string]string{"z": "<>\u2028", "a": "\xff\n"},
		[]string{strings.Repeat("ёж\t", 100000), "tail"},
		[]any{strings.Repeat("x", 100000), make(chan int)},
		"after error",
	} {
		want, err := json.Marshal(value)
		got, marshalErr := jsonwire.Marshal(&scratch, value)
		digest, hashErr := jsonwire.SHA256(value)
		if err != nil {
			if marshalErr == nil || hashErr == nil {
				t.Fatalf("invalid %T accepted", value)
			}
			continue
		}
		if marshalErr != nil || hashErr != nil || !bytes.Equal(got, want) || digest != sha256.Sum256(want) {
			t.Fatalf("JSON bytes or digest differ for %T: %v, %v", value, marshalErr, hashErr)
		}
	}
}
