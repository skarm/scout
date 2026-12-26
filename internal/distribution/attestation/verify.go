// Package attestation verifies a DSSE in-toto statement with an explicitly
// trusted operator public key and a specific artifact digest. It does not infer
// trust from bundled certificates, key IDs, transparency logs or registry claims.
package attestation

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
)

const (
	fieldDsseEnvelope  = "dsseEnvelope"
	fieldPayloadType   = "payloadType"
	fieldPayload       = "payload"
	fieldSignatures    = "signatures"
	fieldSig           = "sig"
	fieldType          = "_type"
	fieldSubject       = "subject"
	fieldName          = "name"
	fieldDigest        = "digest"
	fieldSHA256        = "sha256"
	fieldPredicateType = "predicateType"
	fieldPredicate     = "predicate"
)

const (
	// MaxTrustedKeyBytes bounds the trusted public key input.
	MaxTrustedKeyBytes        = 64 << 10
	maxArtifactNameBytes      = 4096
	maxEnvelopeSignatures     = 64
	maxEnvelopeSignatureBytes = 8192
	maxStatementSubjects      = 256
	minRSAKeyBits             = 2048
	maxRSAKeyBits             = 8192
	minRSAExponent            = 65537
)

const attestationSchema = "scout.attestation/v1"

type (
	Artifact struct{ Name, SHA256 string }
	result   struct {
		Schema            string `json:"schema"`
		Verified          bool   `json:"verified"`
		Code              string `json:"code"`
		KeySHA256         string `json:"key_sha256,omitempty"`
		PayloadSHA256     string `json:"payload_sha256,omitempty"`
		ArtifactSHA256    string `json:"artifact_sha256"`
		SubjectNameSHA256 string `json:"subject_name_sha256"`
	}
)

type signedEnvelope struct {
	payload, pae []byte
	signatures   [][]byte
}

func Verify(ctx context.Context, trustedKey, envelope []byte, artifact Artifact) (result, error) {
	out := result{
		Schema:            attestationSchema,
		Code:              "invalid_input",
		ArtifactSHA256:    artifact.SHA256,
		SubjectNameSHA256: digest([]byte(artifact.Name)),
	}
	if ctx == nil || len(trustedKey) > MaxTrustedKeyBytes || artifact.Name == "" || len(artifact.Name) > maxArtifactNameBytes || len(artifact.SHA256) != 2*sha256.Size {
		return out, errors.New("invalid attestation input")
	}

	if err := ctx.Err(); err != nil {
		return out, err
	}

	if _, err := hex.DecodeString(artifact.SHA256); err != nil || artifact.SHA256 != strings.ToLower(artifact.SHA256) {
		return out, errors.New("invalid artifact digest")
	}

	key, der, err := parseKey(trustedKey)
	if err != nil {
		return out, err
	}

	out.KeySHA256 = digest(der)

	envelopeData, err := parseEnvelope(ctx, envelope)
	if err != nil {
		return out, err
	}

	out.PayloadSHA256 = digest(envelopeData.payload)
	valid := false

	for _, sig := range envelopeData.signatures {
		if err := ctx.Err(); err != nil {
			return out, err
		}

		valid = verifySignature(key, envelopeData.pae, sig) || valid
	}

	if !valid {
		out.Code = "signature_mismatch"
		return out, nil
	}

	matched, err := matchesSubject(ctx, envelopeData.payload, artifact)
	if err != nil {
		return out, err
	}

	if !matched {
		out.Code = "subject_mismatch"
		return out, nil
	}

	out.Verified = true
	out.Code = "verified_explicit_key_and_artifact"

	return out, nil
}

func parseEnvelope(ctx context.Context, envelope []byte) (signedEnvelope, error) {
	var out signedEnvelope

	root, err := jsonconfig.Parse(ctx, string(envelope))
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			return out, contextErr
		}

		return out, errors.New("invalid attestation envelope")
	}

	if nested := root.Get(fieldDsseEnvelope); nested != nil {
		root = nested
	}

	kind, ok := root.Get(fieldPayloadType).Text()
	if !ok || kind != "application/vnd.in-toto+json" {
		return out, errors.New("unsupported attestation payload type")
	}

	encoded, ok := root.Get(fieldPayload).Text()
	if !ok {
		return out, errors.New("attestation payload required")
	}

	out.payload, err = decode(encoded)
	if err != nil || len(out.payload) > jsonconfig.MaxBytes {
		return out, errors.New("invalid attestation payload")
	}

	signatures := root.Get(fieldSignatures)
	if signatures == nil || signatures.Kind != jsonconfig.KindArray || len(signatures.Elements) < 1 || len(signatures.Elements) > maxEnvelopeSignatures {
		return out, errors.New("invalid attestation signature inventory")
	}

	for _, entry := range signatures.Elements {
		encoded, ok := entry.Get(fieldSig).Text()
		if !ok {
			return out, errors.New("invalid attestation signature")
		}

		sig, err := decode(encoded)
		if err != nil || len(sig) > maxEnvelopeSignatureBytes {
			return out, errors.New("invalid attestation signature encoding")
		}

		out.signatures = append(out.signatures, sig)
	}

	out.pae = []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(kind), kind, len(out.payload), out.payload))

	return out, nil
}

func matchesSubject(ctx context.Context, payload []byte, artifact Artifact) (bool, error) {
	statement, err := jsonconfig.Parse(ctx, string(payload))
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			return false, contextErr
		}

		return false, errors.New("invalid signed statement")
	}

	kind, ok := statement.Get(fieldType).Text()
	if !ok || kind != "https://in-toto.io/Statement/v1" && kind != "https://in-toto.io/Statement/v0.1" {
		return false, errors.New("unsupported signed statement")
	}

	if !validPredicate(statement) {
		return false, errors.New("invalid signed predicate declaration")
	}

	subjects := statement.Get(fieldSubject)
	if subjects == nil || subjects.Kind != jsonconfig.KindArray || len(subjects.Elements) > maxStatementSubjects {
		return false, errors.New("invalid signed subjects")
	}

	matches := 0
	names := make(map[string]bool)

	for _, subject := range subjects.Elements {
		name, ok := subject.Get(fieldName).Text()
		if !validSubject(subject) || kind == "https://in-toto.io/Statement/v0.1" && (!ok || name == "" || names[name]) {
			return false, errors.New("invalid signed subject")
		}

		names[name] = true
		hash, _ := subject.Get(fieldDigest).Get(fieldSHA256).Text()

		if name != artifact.Name {
			continue
		}

		if hash != artifact.SHA256 {
			return false, nil
		}

		matches++
	}

	return matches == 1, nil
}

// The predicate's content is deliberately not evaluated as an installation
// policy. Its required type declaration and optional object still belong to
// both supported versions of the signed Statement, not to an extension.
func validPredicate(statement *jsonconfig.Node) bool {
	typ, ok := statement.Get(fieldPredicateType).Text()
	if !ok || typ == "" {
		return false
	}

	// url.Parse lowercases the scheme, so compare it to the original prefix.
	u, err := url.Parse(typ)
	if err != nil || !u.IsAbs() || !strings.HasPrefix(typ, u.Scheme+":") || u.Host != strings.ToLower(u.Host) {
		return false
	}

	if predicate := statement.Get(fieldPredicate); predicate != nil && predicate.Kind != jsonconfig.KindObject {
		return false
	}

	return true
}

func validSubject(subject *jsonconfig.Node) bool {
	if subject.Kind != jsonconfig.KindObject {
		return false
	}

	if name := subject.Get(fieldName); name != nil && name.Kind != jsonconfig.KindString {
		return false
	}

	digests := subject.Get(fieldDigest)
	if digests == nil || digests.Kind != jsonconfig.KindObject || len(digests.Members) == 0 {
		return false
	}

	for _, digest := range digests.Members {
		if digest.Value.Kind != jsonconfig.KindString {
			return false
		}
	}

	return true
}

func parseKey(data []byte) (crypto.PublicKey, []byte, error) {
	block, rest := pem.Decode(data)
	if block == nil || len(strings.TrimSpace(string(rest))) > 0 || block.Type != "PUBLIC KEY" {
		return nil, nil, errors.New("one explicit PKIX public key PEM required")
	}

	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, nil, errors.New("invalid public key")
	}

	switch key := key.(type) {
	case ed25519.PublicKey:
		if len(key) == ed25519.PublicKeySize {
			return key, block.Bytes, nil
		}
	case *ecdsa.PublicKey:
		if key.Curve.Params().Name == "P-256" {
			return key, block.Bytes, nil
		}
	case *rsa.PublicKey:
		if key.N.BitLen() >= minRSAKeyBits && key.N.BitLen() <= maxRSAKeyBits && key.E >= minRSAExponent {
			return key, block.Bytes, nil
		}
	}

	return nil, nil, errors.New("supported keys: Ed25519, P-256 ECDSA ASN.1 or RSA-PSS SHA-256")
}

func verifySignature(key crypto.PublicKey, body, sig []byte) bool {
	hash := sha256.Sum256(body)

	switch key := key.(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(key, body, sig)
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(key, hash[:], sig)
	case *rsa.PublicKey:
		return rsa.VerifyPSS(key, crypto.SHA256, hash[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	}

	return false
}

func decode(text string) ([]byte, error) {
	// Neither DSSE alphabet permits MIME line folding (RFC 4648 §3.3).
	if strings.ContainsAny(text, "\r\n") {
		return nil, errors.New("invalid base64")
	}

	for _, encoding := range []*base64.Encoding{base64.StdEncoding.Strict(), base64.RawStdEncoding.Strict(), base64.URLEncoding.Strict(), base64.RawURLEncoding.Strict()} {
		if data, err := encoding.DecodeString(text); err == nil {
			return data, nil
		}
	}

	return nil, errors.New("invalid base64")
}
func digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
