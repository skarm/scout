package attestation_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/skarm/scout/internal/distribution/attestation"
)

func TestEnvelopeBase64LineBreaks(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	artifact, envelope, trusted := signedEnvelope(t, key)
	for _, field := range []string{`"payload":"`, `"sig":"`} {
		broken := strings.Replace(string(envelope), field, field+`\r\n`, 1)
		if _, err := attestation.Verify(t.Context(), trusted, []byte(broken), artifact); err == nil {
			t.Errorf("line break accepted in %s", field)
		}
	}
}

func TestVerifyPreservesContextErrors(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	artifact, envelope, trusted := signedEnvelope(t, key)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	for _, ctx := range []context.Context{cancelled, expired} {
		result, err := attestation.Verify(ctx, trusted, envelope, artifact)
		if result.Verified || !errors.Is(err, ctx.Err()) {
			t.Fatalf("expected %v, got %+v and %v", ctx.Err(), result, err)
		}
	}
}

func TestExplicitKeyAndArtifactBinding(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	artifact, envelope, trusted := signedEnvelope(t, key)
	result, err := attestation.Verify(context.Background(), trusted, envelope, artifact)
	if err != nil || !result.Verified || result.KeySHA256 == "" || result.PayloadSHA256 == "" {
		t.Fatalf("%+v %v", result, err)
	}
	otherArtifact := artifact
	otherArtifact.SHA256 = strings.Repeat("a", 64)
	result, err = attestation.Verify(context.Background(), trusted, envelope, otherArtifact)
	if err != nil || result.Verified || result.Code != "subject_mismatch" {
		t.Fatalf("unrelated artifact trusted: %+v %v", result, err)
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, _, wrong := signedEnvelope(t, other)
	result, err = attestation.Verify(context.Background(), wrong, envelope, artifact)
	if err != nil || result.Verified || result.Code != "signature_mismatch" {
		t.Fatalf("untrusted signer accepted: %+v %v", result, err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(envelope, &decoded); err != nil {
		t.Fatal(err)
	}
	decoded["payloadType"] = "application/json"
	invalid, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attestation.Verify(context.Background(), trusted, invalid, artifact); err == nil {
		t.Fatal("unsupported payload type accepted")
	}
	duplicate := strings.Replace(string(envelope), `"payloadType":`, `"payloadType":"application/json","payloadType":`, 1)
	if _, err := attestation.Verify(context.Background(), trusted, []byte(duplicate), artifact); err == nil {
		t.Fatal("ambiguous envelope accepted")
	}
	encoded, ok := decoded["payload"].(string)
	if !ok {
		t.Fatal("fixture is missing the encoded payload")
	}
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	mutated := bytes.Replace(payload, []byte("https://example.invalid/test"), []byte("https://example.invalid/changed"), 1)
	if bytes.Equal(mutated, payload) {
		t.Fatal("fixture is missing the original predicate type")
	}
	decoded["payloadType"] = "application/vnd.in-toto+json"
	decoded["payload"] = base64.RawURLEncoding.EncodeToString(mutated)
	invalid, err = json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	result, err = attestation.Verify(context.Background(), trusted, invalid, artifact)
	if err != nil || result.Verified || result.Code != "signature_mismatch" {
		t.Fatalf("modified payload with unchanged subject: got %+v, %v; want signature_mismatch", result, err)
	}
}

func TestSupportedAlgorithmsAndOMSWrapper(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []crypto.Signer{ec, rsaKey} {
		artifact, envelope, trusted := signedEnvelope(t, key)
		wrapped := append([]byte(`{"verificationMaterial":{"untrusted":"ignored"},"dsseEnvelope":`), envelope...)
		wrapped = append(wrapped, '}')
		r, err := attestation.Verify(context.Background(), trusted, wrapped, artifact)
		if err != nil || !r.Verified {
			t.Fatalf("%T failed: %+v %v", key, r, err)
		}
	}
}

func signedEnvelope(t *testing.T, key crypto.Signer) (attestation.Artifact, []byte, []byte) {
	t.Helper()
	sum := sha256.Sum256([]byte("inert artifact bytes"))
	hash := hex.EncodeToString(sum[:])
	payload := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"bundle.zip","digest":{"sha256":"` + hash + `"}}],"predicateType":"https://example.invalid/test"}`)
	envelope, trusted := signStatement(t, key, payload)
	return attestation.Artifact{Name: "bundle.zip", SHA256: hash}, envelope, trusted
}

func signStatement(t *testing.T, key crypto.Signer, payload []byte) ([]byte, []byte) {
	t.Helper()
	kind := "application/vnd.in-toto+json"
	// Construct the verifier's input from the DSSE protocol, independently of
	// the product implementation. Key IDs are intentionally irrelevant hints.
	pae := []byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(kind), kind, len(payload)))
	pae = append(pae, payload...)
	message := pae
	var options crypto.SignerOpts = crypto.Hash(0)
	if _, ok := key.(ed25519.PrivateKey); !ok {
		hash := sha256.Sum256(pae)
		message = hash[:]
		options = crypto.SHA256
	}
	if _, ok := key.(*rsa.PrivateKey); ok {
		options = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
	}
	sig, err := key.Sign(rand.Reader, message, options)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := json.Marshal(map[string]any{
		"payloadType": kind,
		"payload":     base64.RawURLEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{
			"keyid": "not-trusted-by-the-verifier",
			"sig":   base64.StdEncoding.EncodeToString(sig),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return envelope, pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	})
}

// in-toto Statement v1 and v0.1 require predicateType and typed subject fields,
// even when the consumer only evaluates an explicit-key/artifact binding.
func TestConformanceSignedStatementShape(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	artifact, _, _ := signedEnvelope(t, key)
	for _, version := range []string{"v1", "v0.1"} {
		valid := `{"_type":"https://in-toto.io/Statement/` + version + `","subject":[{"name":"bundle.zip","digest":{"sha256":"` + artifact.SHA256 + `"}}],"predicateType":"https://example.invalid/test"}`
		for _, payload := range []string{
			strings.Replace(valid, "https://example.invalid/test", "HTTPS://example.invalid/test", 1),
			strings.Replace(valid, `,"predicateType":"https://example.invalid/test"`, "", 1),
			strings.Replace(valid, `"predicateType":"https://example.invalid/test"`, `"predicateType":42`, 1),
			strings.Replace(valid, `"predicateType":"https://example.invalid/test"`, `"predicateType":"relative"`, 1),
			strings.Replace(valid, `"predicateType":"https://example.invalid/test"`, `"predicateType":"https://example.invalid/test","predicate":[]`, 1),
			strings.Replace(valid, `"subject":[`, `"subject":[{},`, 1),
		} {
			envelope, trusted := signStatement(t, key, []byte(payload))
			r, err := attestation.Verify(t.Context(), trusted, envelope, artifact)
			if err == nil || r.Verified {
				t.Errorf("signed malformed %s statement accepted: %s", version, payload)
			}
		}
		// Unknown predicate types and extension fields must remain interoperable.
		for _, payload := range []string{valid, strings.TrimSuffix(valid, "}") + `,"predicate":{},"example.test/extension":{"anything":true}}`} {
			envelope, trusted := signStatement(t, key, []byte(payload))
			r, err := attestation.Verify(t.Context(), trusted, envelope, artifact)
			if err != nil || !r.Verified {
				t.Fatalf("valid %s statement rejected: %+v %v", version, r, err)
			}
		}
	}
}
