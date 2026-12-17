//go:build !go1.27 || !goexperiment.jsonv2

// Package jsonwire encodes compact JSON with encoding/json's original wire semantics.
package jsonwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
)

// Marshal returns the original encoder's output without copying it into scratch.
func Marshal(_ *bytes.Buffer, value any) ([]byte, error) {
	return json.Marshal(value)
}

// SHA256 hashes the compact JSON representation.
func SHA256(value any) ([sha256.Size]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return [sha256.Size]byte{}, err
	}

	return sha256.Sum256(data), nil
}
