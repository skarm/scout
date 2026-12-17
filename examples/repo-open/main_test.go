package main

import (
	"encoding/json"
	"io"
	"testing"
)

func TestInvalidResponseKeepsEditorClosed(t *testing.T) {
	for _, s := range []string{"", "{}", "null", `{"operation":"scan","evaluation":{"decision":"allow"}}`} {
		if checkResult([]byte(s), 0, "/tmp", io.Discard) != 2 {
			t.Fatal("unbound report authorized opening")
		}
	}
}

func TestRepositoryStreamR18(t *testing.T) {
	for _, input := range []string{`{"v":"a    b \"   c\\",   "n":42}`, "[1   2]", "null \n  null", `["   ",  "a\\\"  b"]`} {
		var stream reportStream
		for _, c := range []byte(input) {
			if _, err := stream.Write([]byte{c}); err != nil {
				t.Fatal(err)
			}
		}
		if json.Valid([]byte(input)) != json.Valid(stream.data.Bytes()) {
			t.Fatal(input)
		}
		if json.Valid([]byte(input)) {
			var a, b any
			if json.Unmarshal([]byte(input), &a) != nil || json.Unmarshal(stream.data.Bytes(), &b) != nil {
				t.Fatal(input)
			}
			x, _ := json.Marshal(a)
			y, _ := json.Marshal(b)
			if string(x) != string(y) {
				t.Fatal(input)
			}
		}
	}
}
