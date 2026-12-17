//go:build go1.27 && goexperiment.jsonv2

// Package jsonwire encodes compact JSON with encoding/json's original wire semantics.
package jsonwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
)

// Marshal returns compact JSON valid until the caller reuses scratch.
func Marshal(scratch *bytes.Buffer, value any) ([]byte, error) {
	scratch.Reset()

	if err := jsonv2.MarshalWrite(scratch, value, json.DefaultOptionsV1()); err != nil {
		return nil, err
	}

	return scratch.Bytes(), nil
}

// SHA256 streams the same bytes as json.Marshal directly into the hash.
func SHA256(value any) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte

	h := sha256.New()
	if err := jsonv2.MarshalWrite(h, value, json.DefaultOptionsV1()); err != nil {
		return sum, err
	}

	h.Sum(sum[:0])

	return sum, nil
}
